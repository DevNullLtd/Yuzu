/**
 * test_outbound_transport.cpp: the PR 0.2 outbound HTTP transport (server/core/src/
 * outbound_transport.hpp), one case or section per row of the interface spec's test trace. Single
 * runs; the repeated Part B rows (N = 20 / 5) are in test_outbound_transport_partb.cpp.
 *
 * Ground truth is the fake vendor fixture's server-side record (tests/unit/server/fake_vendor/):
 * connections accepted, application bytes read and the kernel's tcpi_bytes_received per
 * connection. The transport's own report is what is judged, never the evidence.
 *
 * Most cases assert the outcome AND the reason (YUZU_CHECK_SEND). Some assert less, or something
 * else, on purpose; this is not a complete list. The partly handed body case rules outcomes out
 * (`!= Definite`, `!= NotSent`) and checks FinalMidBody only when it read a status of 200; the
 * "no status is stored as 0" case checks the outcome and the status in its first section; the
 * second-socket refusal case checks the reason only in the rows where httplib opens a second
 * socket; the outcome counter case checks metric labels and counts, not reasons; and the
 * interface-shape and connect-timeout cases send nothing. Wall-clock bounds are asserted as bounds
 * (D + 500 ms plus kSchedSlack, never exact times). Some of the waits that decide a case's timing
 * carry a "TIMING:" comment; others do not (for example the short pauses in a response handler
 * that let a reset arrive before the acknowledgement is sampled), and neither do the cheap
 * elapsed-time checks (under 200 ms, 500 ms or 1 s) or the `within_hard_end` checks inside other
 * cases.
 *
 */

// Whole file compiled out under TSan: most cases drive the real transport, whose loopback httplib
// client hits the glibc getaddrinfo_a crash under this repo's TSan build (#2504), as in
// test_webhook_store.cpp and the other loopback-httplib tests. The few cases that build no client
// (config checks, refusals before any connect) go with them, because the guard covers the whole
// file. The watchdog and the fixture's threads therefore have no TSan coverage from this file.
#if defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define YUZU_TSAN_BUILD 1
#endif
#endif
#if defined(__SANITIZE_THREAD__)
#define YUZU_TSAN_BUILD 1
#endif

#ifndef YUZU_TSAN_BUILD

#include "../../../server/core/src/outbound_transport.hpp"

// N10 / A-NS6: the interface header pulls in no httplib (checked before anything else is included).
#ifdef CPPHTTPLIB_VERSION
#error "outbound_transport.hpp must not include httplib.h"
#endif

#include "../scoped_env.hpp"
#include "../test_log_capture.hpp"
#include "../tls_probe.hpp"
#include "outbound_client_cert_support.hpp"
#include "outbound_test_support.hpp"

#include <yuzu/metrics.hpp>

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/resource.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <expected>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>
#include <vector>

using namespace yuzu::test::outbound;
namespace oc = yuzu::test::outbound;
using namespace std::chrono_literals;
using ob::OutcomeReason;
using ob::SendOutcome;
using R = ob::OutcomeReason;
using O = ob::SendOutcome;

namespace {

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

fv::ListenerOptions scripted(std::vector<fv::Script> scripts, bool tls = false) {
    fv::ListenerOptions o;
    o.tls = tls;
    o.scripts = std::move(scripts);
    return o;
}

/// A config whose fault hook counts every call (no throw): proof that no client was constructed
/// when the count stays 0 (R5.8).
struct HookCounter {
    std::shared_ptr<std::atomic<int>> calls = std::make_shared<std::atomic<int>>(0);
    [[nodiscard]] ob::TransportConfig config() const {
        auto c = test_config();
        c.fault_hook = [calls = calls](ob::TransportHook) {
            calls->fetch_add(1);
        };
        return c;
    }
};

std::string body_of_size(std::size_t n, char c = 'b') {
    return std::string(n, c);
}

} // namespace

// ── Interface ────────────────────────────────────────────────────────────────

TEST_CASE("outbound_transport: interface shapes (A-NN5, N10)", "[outbound_transport]") {
    static_assert(std::is_abstract_v<ob::OutboundTransport>);
    static_assert(std::is_base_of_v<ob::OutboundTransport, ob::HttplibOutboundTransport>);
    static_assert(std::is_final_v<ob::HttplibOutboundTransport>);
    static_assert(std::has_virtual_destructor_v<ob::OutboundTransport>);
    // A-NN5: the core is held by value, non-const, so the result moves without copying the body.
    static_assert(std::is_same_v<decltype(ob::SendResult::core), ob::SendCore>);
    static_assert(!std::is_const_v<decltype(ob::SendResult::core)>);
    static_assert(std::is_nothrow_move_constructible_v<ob::SendResult>);
    static_assert(std::is_nothrow_move_assignable_v<ob::SendResult>);
    static_assert(std::is_same_v<decltype(ob::SendResult::release), ob::ReleaseRecord>);
    // N10: plain header lines, in order, duplicates kept.
    static_assert(std::is_same_v<ob::Headers, std::vector<std::pair<std::string, std::string>>>);
    // The destination policy is required: a request cannot be built without naming one.
    static_assert(!std::is_default_constructible_v<ob::PreparedRequest>);
    static_assert(
        std::is_same_v<decltype(ob::Deadline::at), std::chrono::steady_clock::time_point>);
    // R7: two cores compare whole (the guard's decision is not part of them).
    ob::SendCore a;
    ob::SendCore b;
    CHECK(a == b);
    b.status = 200;
    CHECK_FALSE(a == b);
}

// ── R3.4: config validation ──────────────────────────────────────────────────

TEST_CASE("outbound_transport: connect timeout must be whole seconds >= 1 s (R3.4, S6)",
          "[outbound_transport]") {
    auto c = test_config();
    for (const Ms bad : {0ms, 500ms, 1500ms, -1000ms, 999ms, 2001ms}) {
        CAPTURE(bad.count());
        c.connect_timeout = bad;
        CHECK_FALSE(ob::transport_config_error(c).empty());
        CHECK_THROWS_AS(
            [&] {
                ob::HttplibOutboundTransport t(c);
            }(),
            std::invalid_argument);
    }
    for (const Ms good : {1000ms, 2000ms, 30000ms}) {
        CAPTURE(good.count());
        c.connect_timeout = good;
        CHECK(ob::transport_config_error(c).empty());
        CHECK_NOTHROW([&] {
            ob::HttplibOutboundTransport t(c);
        }());
    }
    c = test_config();
    c.read_timeout = 0ms;
    CHECK_FALSE(ob::transport_config_error(c).empty());
    c = test_config();
    c.write_timeout = 0ms;
    CHECK_FALSE(ob::transport_config_error(c).empty());
    CHECK(ob::transport_config_error(test_config()).empty());
}

// ── NotSent before any client (S9, A-NN4, A-NN6, A-NN7, N2, R5.8, S4) ─────────

TEST_CASE("outbound_transport: an invalid request is NotSent InvalidRequest, no client (S9, A-NN7)",
          "[outbound_transport]") {
    fv::Listener l;
    REQUIRE(l.ok());
    HookCounter hooks;
    ob::HttplibOutboundTransport t(hooks.config());

    std::vector<std::pair<std::string, ob::PreparedRequest>> bad;
    for (const char* m : {"TRACE", "CONNECT", "OPTIONS", "get", "", "POST ", "PROPFIND"}) {
        auto r = request(l.url(), m);
        bad.emplace_back(std::string("method '") + m + "'", r);
    }
    for (const std::string& u :
         {std::string(""), std::string("ftp://127.0.0.1/"), std::string("file:///etc/passwd"),
          std::string("http://"), std::string("https://"),
          "127.0.0.1:" + std::to_string(l.port()) + "/", std::string("not a url")}) {
        bad.emplace_back("url '" + u + "'", request(u));
    }
    const std::vector<std::pair<std::string, std::string>> forbidden = {
        {"Expect", "100-continue"},  {"expect", ""},          {"ACCEPT-ENCODING", "br"},
        {"Host", "evil.test"},       {"content-length", "5"}, {"Transfer-Encoding", "chunked"},
        {"CONNECTION", "keep-alive"}};
    for (const auto& h : forbidden) {
        auto r = post(l.url(), "x");
        r.headers.push_back(h);
        bad.emplace_back("forbidden header " + h.first, r);
    }
    const std::vector<std::pair<std::string, std::string>> broken = {
        {"X-A\r\nX-B", "1"}, {"X-A", "1\r\nX-Injected: 2"},   {"X-A", "1\nX-Injected: 2"},
        {"X-A\n", "1"},      {"X-A", std::string("a\0b", 3)}, {std::string("X-\0A", 4), "1"}};
    for (const auto& h : broken) {
        auto r = post(l.url(), "x");
        r.headers.push_back(h);
        bad.emplace_back("CR/LF/NUL in a header", r);
    }
    {
        auto r = post(l.url(), "{}", "application/json");
        r.headers.emplace_back("content-type", "text/plain");
        bad.emplace_back("Content-Type header with content_type set", r);
    }

    for (const auto& [what, req] : bad) {
        CAPTURE(what);
        const auto tr = timed_send(t, req, deadline_in(2s));
        YUZU_CHECK_SEND(tr.r, O::NotSent, R::InvalidRequest);
        CHECK(tr.r.attempts == 0);
        CHECK(tr.r.release.decision.reason == ob::CleanReason::NotMarked);
        CHECK(tr.elapsed() < 500ms);
    }
    CHECK(hooks.calls->load() == 0); // no client was ever constructed
    std::this_thread::sleep_for(kQuiet);
    CHECK(l.accepted() == 0);

    // Positive control: the six methods and an ordinary custom header do reach the server, and a
    // Content-Type header is accepted when content_type is empty.
    std::size_t sent = 0;
    for (const char* m : {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"}) {
        CAPTURE(m);
        auto r = request(l.url("/m"), m,
                         std::string(m) == "GET" || std::string(m) == "HEAD" ? "" : "{}");
        r.headers.emplace_back("X-Yuzu-Test", "1");
        if (std::string(m) == "PUT")
            r.headers.emplace_back("Content-Type", "application/json");
        const auto tr = timed_send(t, r, deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
        ++sent;
    }
    const auto cs = settled(l, sent);
    INFO(describe(cs));
    REQUIRE(cs.size() == sent);
    for (const auto& c : cs) {
        CHECK(c.head_complete);
        CHECK(lower(c.request_head).find("x-yuzu-test: 1\r\n") != std::string::npos);
        check_kernel_view_plain(c);
    }
}

TEST_CASE("outbound_transport: a deadline already reached is NotSent DeadlineBeforeConnect (N2)",
          "[outbound_transport]") {
    fv::Listener l;
    REQUIRE(l.ok());
    GatedLookup lookup({"127.0.0.1"}, 0ms);
    HookCounter hooks;
    ob::HttplibOutboundTransport t(hooks.config(), lookup.fn(),
                                   std::make_shared<net::ResolverPool>());
    for (const auto d : {ob::Deadline{Clock::now() - 1ms}, ob::Deadline{Clock::now()}}) {
        for (const auto& url : {l.url(), l.host_url()}) {
            CAPTURE(url);
            const auto tr = timed_send(t, request(url), d);
            YUZU_CHECK_SEND(tr.r, O::NotSent, R::DeadlineBeforeConnect);
            CHECK(tr.r.attempts == 0);
            CHECK(tr.elapsed() < 200ms);
        }
    }
    CHECK(lookup.calls() == 0); // checked before the lookup
    CHECK(hooks.calls->load() == 0);
    std::this_thread::sleep_for(kQuiet);
    CHECK(l.accepted() == 0);
}

TEST_CASE("outbound_transport: a refused or unresolvable destination is NotSent, no client (R5.8)",
          "[outbound_transport]") {
    fv::Listener l;
    REQUIRE(l.ok());
    const std::string port = std::to_string(l.port());

    struct Case {
        const char* what;
        std::string url;
        net::LookupFn lookup;
        std::shared_ptr<net::ResolverPool> pool;
        R want;
    };
    std::vector<Case> cases;
    cases.push_back({"metadata literal",
                     "http://169.254.169.254/latest/meta-data/",
                     {},
                     {},
                     R::DestinationRefused});
    cases.push_back({"IPv6 link-local literal",
                     "http://[fe80::1]:" + port + "/",
                     {},
                     {},
                     R::DestinationRefused});
    cases.push_back(
        {"unspecified literal", "http://0.0.0.0:" + port + "/", {}, {}, R::DestinationRefused});
    // Every answer is judged: the live listener's address first does not rescue the answer.
    cases.push_back({"a name with one refused answer", l.host_url(),
                     fixed_lookup({"127.0.0.1", "169.254.169.254"}),
                     std::make_shared<net::ResolverPool>(), R::DestinationRefused});
    cases.push_back({"a name that does not resolve", l.host_url(), not_found_lookup(),
                     std::make_shared<net::ResolverPool>(), R::DestinationUnresolved});
    cases.push_back({"a full resolver pool", l.host_url(), fixed_lookup({"127.0.0.1"}),
                     std::make_shared<net::ResolverPool>(0), R::DestinationResolverBusy});

    for (const auto& c : cases) {
        CAPTURE(c.what);
        HookCounter hooks;
        ob::HttplibOutboundTransport t(hooks.config(), c.lookup, c.pool);
        const auto tr = timed_send(t, post(c.url, "{}"), deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::NotSent, c.want);
        CHECK(tr.r.attempts == 0);
        CHECK(hooks.calls->load() == 0); // R5.8: no client object existed
    }
    std::this_thread::sleep_for(kQuiet);
    CHECK(l.accepted() == 0);
}

TEST_CASE("outbound_transport: no descriptor to reserve is NotSent LocalResourceUnavailable (S4)",
          "[outbound_transport]") {
    // Lower RLIMIT_NOFILE to the current highest descriptor and fill every gap, so the guard's
    // reserve fails. Restored on every path. With no free slot `open(/dev/null)` fails; with one
    // free slot it succeeds and the AF_UNIX refusal socket fails (A-G3): either way the guard is
    // not ready, `reserved()` is false and no client is built.
    const int free_slots = GENERATE(0, 1);
    CAPTURE(free_slots);
    rlimit old{};
    REQUIRE(::getrlimit(RLIMIT_NOFILE, &old) == 0);
    HookCounter hooks;
    ob::HttplibOutboundTransport t(hooks.config());
    fv::RefusedPort rp;
    REQUIRE(rp.ok());
    const auto req = request("http://127.0.0.1:" + std::to_string(rp.port()) + "/");

    int highest = 0;
    if (const std::unique_ptr<DIR, int (*)(DIR*)> d{::opendir("/proc/self/fd"), &::closedir}) {
        while (const dirent* e = ::readdir(d.get()))
            highest = std::max(highest, std::atoi(e->d_name));
    }
    struct Restore {
        rlimit old;
        std::vector<int> fds;
        /// Closes and forgets every held descriptor; the destructor does the same, so a path that
        /// leaves early closes each one exactly once.
        void close_fds() {
            for (const int fd : fds)
                ::close(fd);
            fds.clear();
        }
        ~Restore() {
            close_fds();
            (void)::setrlimit(RLIMIT_NOFILE, &old);
        }
    } restore{old, {}};
    rlimit low = old;
    low.rlim_cur = static_cast<rlim_t>(highest) + 1;
    REQUIRE(::setrlimit(RLIMIT_NOFILE, &low) == 0);
    restore.fds.reserve(static_cast<std::size_t>(low.rlim_cur));
    for (int fd; (fd = ::open("/dev/null", O_RDONLY | O_CLOEXEC)) >= 0;)
        restore.fds.push_back(fd);
    if (free_slots == 1 && !restore.fds.empty()) {
        ::close(restore.fds.back());
        restore.fds.pop_back();
    }

    const auto r = t.send(req, deadline_in(2s));

    restore.close_fds();
    REQUIRE(::setrlimit(RLIMIT_NOFILE, &old) == 0);

    YUZU_CHECK_SEND(r, O::NotSent, R::LocalResourceUnavailable);
    CHECK(r.attempts == 0);
    CHECK(hooks.calls->load() == 0);
    CHECK_FALSE(r.release.reserved); // the guard was not ready: nothing held, no client
}

TEST_CASE("outbound_transport: a never-answering or late lookup ends by D + 500 ms (R2, N2)",
          "[outbound_transport]") {
    // TIMING: D = 1 s; the call must end by D + 500 ms although the lookup has not answered.
    fv::Listener l;
    REQUIRE(l.ok());
    const Ms answer_after = GENERATE(Ms(-1), Ms(2000)); // never (until released); at D + 1 s
    CAPTURE(answer_after.count());
    GatedLookup lookup({"127.0.0.1"}, answer_after);
    ob::HttplibOutboundTransport t(test_config(), lookup.fn(),
                                   std::make_shared<net::ResolverPool>());
    const auto d = deadline_in(1000ms);
    const auto tr = timed_send(t, post(l.host_url(), "{}"), d);
    INFO("returned " << ms_after_deadline(tr, d) << " ms after D");
    YUZU_CHECK_SEND(tr.r, O::NotSent, R::DeadlineBeforeConnect);
    CHECK(within_hard_end(tr, d));
    CHECK(tr.r.attempts == 0);
    CHECK(lookup.calls() == 1);
    // T1d(c): the late answer names the live listener; nothing may reach it afterwards (G4).
    lookup.release();
    std::this_thread::sleep_for(Ms(1500));
    CHECK(l.accepted() == 0);
}

TEST_CASE("outbound_transport: a slow lookup counts against the total deadline (R3, B3, S12)",
          "[outbound_transport]") {
    // TIMING: lookup 600 ms, then a dripped status line; the call must end at T0 + D (not at
    // lookup + D, and not earlier because the lookup time was taken off twice).
    fv::Listener l{scripted({fv::Script::drip_status_line(Ms(100))})};
    REQUIRE(l.ok());
    GatedLookup lookup({"127.0.0.1"}, 600ms);
    ob::HttplibOutboundTransport t(test_config(), lookup.fn(),
                                   std::make_shared<net::ResolverPool>());
    const auto d = deadline_in(2000ms);
    const auto tr = timed_send(t, post(l.host_url(), "{}"), d);
    INFO("returned " << ms_after_deadline(tr, d) << " ms after D");
    YUZU_CHECK_SEND(tr.r, O::Ambiguous, R::DeadlineExceeded);
    CHECK(tr.returned_at >= d.at - 50ms); // not earlier
    CHECK(within_hard_end(tr, d));        // not later
    const auto at_return = l.snapshot_now();
    const auto cs = settled(l, 1);
    INFO(describe(cs));
    REQUIRE(cs.size() == 1);
    CHECK(cs[0].head_complete);
    CHECK(cs[0].body_complete);
    check_kernel_view_plain(cs[0]);
    check_no_payload_after_return(at_return, l.records());
}

TEST_CASE("outbound_transport: a watchdog cut during connect is NotSent DeadlineDuringConnect "
          "(A-NN1, T1b)",
          "[outbound_transport]") {
    // TIMING: black-holed connect with a connect timeout (3 s) past D (1 s): only the watchdog can
    // end the call, by D + 500 ms, and nothing was written.
    fv::BlackHole bh;
    REQUIRE(bh.ok());
    auto cfg = test_config();
    cfg.connect_timeout = std::chrono::seconds(3);
    ob::HttplibOutboundTransport t(cfg);
    const auto d = deadline_in(1000ms);
    const auto tr =
        timed_send(t, post("http://127.0.0.1:" + std::to_string(bh.port()) + "/", "{}"), d);
    INFO("returned " << ms_after_deadline(tr, d) << " ms after D");
    YUZU_CHECK_SEND(tr.r, O::NotSent, R::DeadlineDuringConnect);
    CHECK(tr.returned_at >= d.at - 50ms);
    CHECK(within_hard_end(tr, d));
    CHECK(tr.r.attempts == 1);
}

// ── EC4: refused vs reset after the request line ─────────────────────────────

TEST_CASE("outbound_transport: connect refused is NotSent; reset after the request line is "
          "Ambiguous (EC4)",
          "[outbound_transport]") {
    SECTION("refused") {
        fv::RefusedPort rp;
        REQUIRE(rp.ok());
        ob::HttplibOutboundTransport t(test_config());
        const auto tr = timed_send(
            t, post("http://127.0.0.1:" + std::to_string(rp.port()) + "/", "{}"), deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::NotSent, R::PreWriteError);
        CHECK(tr.r.attempts == 1);
        CHECK(tr.elapsed() < 1000ms); // well inside D
    }
    SECTION("refused, a request without a body") {
        // An empty body has nothing to hand over; it must not make a refused connect look like a
        // request that may have left (classify step 1 needs !body_handed).
        fv::RefusedPort rp;
        REQUIRE(rp.ok());
        ob::HttplibOutboundTransport t(test_config());
        const auto tr = timed_send(
            t, request("http://127.0.0.1:" + std::to_string(rp.port()) + "/"), deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::NotSent, R::PreWriteError);
        CHECK(tr.r.attempts == 1);
    }
    SECTION("RST after the request line") {
        auto s = fv::Script::reset_after(fv::Read::Bytes);
        s.read_bytes = 16;
        fv::Listener l{scripted({s})};
        REQUIRE(l.ok());
        ob::HttplibOutboundTransport t(test_config());
        const auto tr = timed_send(t, post(l.url(), body_of_size(512)), deadline_in(3s));
        CHECK(tr.r.core.outcome == O::Ambiguous);
        CHECK(one_of(tr.r.core.reason, {R::ErrorAfterHeaderWriter, R::ErrorNotAllowListed}));
        CHECK(tr.r.release.decision.reason == ob::CleanReason::NotMarked); // abortive
        const auto cs = settled(l, 1);
        INFO(describe(cs));
        REQUIRE(cs.size() == 1);
        CHECK(cs[0].app_bytes_received >= 1);
        CHECK(cs[0].app_bytes_received <= 16);
        check_kernel_view_plain(cs[0]);
    }
}

// ── R9, S1-S3, NS1, NS2, NS4: early finals and the status fallback ────────────

TEST_CASE("outbound_transport: early finals, status fallback and the bodyless 2xx (R9, NS2, NS4)",
          "[outbound_transport]") {
    // TIMING: each call must end by D + 500 ms (D = 3 s); the reasons do not depend on time.
    ob::HttplibOutboundTransport t(test_config());
    const auto d = deadline_in(3000ms);

    SECTION("204 on the head while 256 KiB is unacknowledged (EF-204-fit)") {
        fv::ListenerOptions o = scripted({fv::Script::early_final(204)});
        o.rcvbuf = 16384;
        fv::Listener l{o};
        REQUIRE(l.ok());
        const auto tr = timed_send(t, post(l.url(), body_of_size(256 * 1024)), d);
        YUZU_CHECK_SEND(tr.r, O::Ambiguous, R::FinalMidBody);
        CHECK(tr.r.core.status == 204); // response_handler does not run for 204: fallback
        CHECK(within_hard_end(tr, d));
        const auto cs = settled(l, 1);
        INFO(describe(cs));
        REQUIRE(cs.size() == 1);
        CHECK(cs[0].body_bytes_at_action == 0);
        CHECK(cs[0].status_sent == 204);
    }
    SECTION("200 with a body on the head while 256 KiB is unacknowledged (EF-200-fit, NS2)") {
        fv::ListenerOptions o = scripted({fv::Script::early_final(200)});
        o.rcvbuf = 16384;
        fv::Listener l{o};
        REQUIRE(l.ok());
        const auto tr = timed_send(t, post(l.url(), body_of_size(256 * 1024)), d);
        // The first sample (response_handler, at the head) wins; the logger's later one must not
        // turn this into Complete.
        YUZU_CHECK_SEND(tr.r, O::Ambiguous, R::FinalMidBody);
        CHECK(tr.r.core.status == 200);
        CHECK(within_hard_end(tr, d));
        const auto cs = settled(l, 1);
        INFO(describe(cs));
        REQUIRE(cs.size() == 1);
        CHECK(cs[0].body_bytes_at_action == 0);
    }
    SECTION("204 after the whole body was read (EF-204-read)") {
        fv::Response r;
        r.status = 204;
        r.framing = fv::Framing::NoBody;
        fv::Listener l{scripted({fv::Script::respond(r)})};
        REQUIRE(l.ok());
        const auto tr = timed_send(t, post(l.url(), body_of_size(4096)), d);
        YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
        CHECK(tr.r.core.status == 204);
        const auto cs = settled(l, 1);
        REQUIRE(cs.size() == 1);
        CHECK(cs[0].body_complete);
    }
    SECTION("HEAD: the status comes from the fallback") {
        fv::Response r;
        r.status = 200;
        r.declared_length = 2; // what a GET would carry; no body follows a HEAD answer
        fv::Listener l{scripted({fv::Script::respond(r)})};
        REQUIRE(l.ok());
        const auto tr = timed_send(t, request(l.url(), "HEAD"), d);
        YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
        CHECK(tr.r.core.status == 200);
        CHECK(tr.r.core.response_body.empty());
    }
    SECTION("bodyless 2xx: an empty request body counts as fully written (NS4)") {
        const std::string method = GENERATE(std::string("GET"), std::string("POST"));
        CAPTURE(method);
        fv::Listener l{scripted({fv::Script::early_final(200)})};
        REQUIRE(l.ok());
        const auto tr = timed_send(t, request(l.url(), method), d);
        YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
        CHECK(tr.r.core.status == 200);
        CHECK(tr.r.core.response_body == "ok");
    }
}

TEST_CASE("outbound_transport: a 2xx over a partly handed body is never Definite, even with "
          "nothing unacked (S2, NS1)",
          "[outbound_transport]") {
    // body_handed compares upload_progress's `current` (bytes httplib handed to the kernel, a
    // count of body bytes only) with the body size: no kernel sequence-space count (a FIN is one
    // byte of it) is involved, and a body one byte short is not written. Here the server answers
    // 200 on the head, never reads the 8 MiB body, then resets. The client's write fails part
    // way. Whatever the socket reads afterwards (a reset socket has nothing unacked, so the J.3
    // sample alone would pass it), the outcome must not be Definite, and a status that was read
    // is FinalMidBody (the body was not handed), not FinalAckUnsampled (the body was).
    fv::Script sc = fv::Script::early_final(200);
    sc.after = fv::After::Reset;
    fv::ListenerOptions o = scripted({sc});
    o.rcvbuf = 16384;
    fv::Listener l{o};
    REQUIRE(l.ok());
    ob::HttplibOutboundTransport t(test_config());
    const auto d = deadline_in(3000ms);
    const std::string body = body_of_size(8u << 20);
    const auto tr = timed_send(t, post(l.url(), body), d);
    CHECK(tr.r.core.outcome != O::Definite);
    CHECK(tr.r.core.outcome != O::NotSent);
    if (tr.r.core.status == 200)
        CHECK(tr.r.core.reason == R::FinalMidBody);
    CHECK(within_hard_end(tr, d));
    const auto cs = settled(l, 1);
    INFO(describe(cs));
    REQUIRE(cs.size() == 1);
    CHECK(cs[0].body_bytes_at_action == 0);
    REQUIRE(cs[0].kernel_bytes_received.has_value());
    CHECK(*cs[0].kernel_bytes_received < body.size()); // the kernel never took the whole body
}

TEST_CASE("outbound_transport: a 2xx after the kernel ACKed an unread body is Definite (R12)",
          "[outbound_transport]") {
    // Known limit, verdict requirement 12: Definite means "reached the server host". The server
    // reads only the head, lets its kernel ACK the 4 KiB body, waits, then answers 200.
    fv::Script s;
    s.read = fv::Read::Head;
    s.pause = Ms(300);
    s.response.body = "ok";
    s.after = fv::After::Hold;
    fv::Listener l{scripted({s})};
    REQUIRE(l.ok());
    ob::HttplibOutboundTransport t(test_config());
    const auto tr = timed_send(t, post(l.url(), body_of_size(4096)), deadline_in(3s));
    YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
    CHECK(tr.r.core.status == 200);
    const auto cs = settled(l, 1);
    INFO(describe(cs));
    REQUIRE(cs.size() == 1);
    CHECK(cs[0].body_bytes_at_action == 0); // the application never read the body ...
    REQUIRE(cs[0].kernel_bytes_received_at_action.has_value());
    // ... but the server host's kernel had all of it before the answer.
    CHECK(*cs[0].kernel_bytes_received_at_action >= cs[0].request_head.size() + 4096);
}

// ── A-NS2 rev 1: a reset socket is not "all acknowledged" ─────────────────────

namespace {

/// A config whose hook `hook` waits `pause` (and does nothing else).
ob::TransportConfig config_pausing_at(ob::TransportHook hook, Ms pause) {
    auto c = test_config();
    c.fault_hook = [hook, pause](ob::TransportHook h) {
        if (h == hook)
            std::this_thread::sleep_for(pause);
    };
    return c;
}

/// The response handler waits `pause` before the transport takes its ack sample (the hook runs
/// ahead of the sample), so a reset the server sent with the answer has been processed by then:
/// the sample sees the socket as the kernel left it.
ob::TransportConfig config_pausing_at_response_handler(Ms pause) {
    return config_pausing_at(ob::TransportHook::ResponseHandler, pause);
}

} // namespace

TEST_CASE("outbound_transport: an early 2xx answered and reset over an unread body is never "
          "Definite (A-NS2 rev 1, O-0.2b B1)",
          "[outbound_transport]") {
    // The server reads the head only, answers 200 with Content-Length: 0 and resets (an RST goes
    // out because the body is unread), so the body, larger than the server's window and smaller
    // than the client's send buffer, was never read. The client's socket is in TCP_CLOSE when the
    // ack sample is taken (the handler waits for the reset), and the guard's J.3 reading reports
    // 0 unacked payload for such a socket whatever was queued. That must not read as
    // "acknowledged": FinalMidBody (Ambiguous), never Complete.
    fv::Script s = fv::Script::early_final(200);
    s.response.body.clear(); // 200 with Content-Length: 0
    s.after = fv::After::Reset;
    fv::ListenerOptions o = scripted({s});
    o.rcvbuf = 16384;
    fv::Listener l{o};
    REQUIRE(l.ok());
    ob::HttplibOutboundTransport t(config_pausing_at_response_handler(300ms));
    const auto d = deadline_in(3000ms);
    const auto tr = timed_send(t, post(l.url(), body_of_size(256 * 1024)), d);
    YUZU_CHECK_SEND(tr.r, O::Ambiguous, R::FinalMidBody);
    CHECK(tr.r.core.status == 200);
    CHECK(within_hard_end(tr, d));
    const auto cs = settled(l, 1);
    INFO(describe(cs));
    REQUIRE(cs.size() == 1);
    CHECK(cs[0].body_bytes_at_action == 0); // the application never read the body
}

TEST_CASE("outbound_transport: the same answer after the server read the whole body is Definite "
          "(A-NS2 rev 1 control)",
          "[outbound_transport]") {
    // Control for the case above: same request, same slow handler, same listener window, but the
    // server reads the whole body first and then answers 200 with Content-Length: 0 and a FIN
    // (not a reset). The sample reads the socket in CLOSE_WAIT with nothing unacknowledged.
    fv::Response r;
    r.status = 200; // Content-Length: 0
    fv::ListenerOptions o = scripted({fv::Script::respond(r)});
    o.rcvbuf = 16384;
    fv::Listener l{o};
    REQUIRE(l.ok());
    ob::HttplibOutboundTransport t(config_pausing_at_response_handler(300ms));
    const auto d = deadline_in(3000ms);
    const std::string body = body_of_size(256 * 1024);
    const auto tr = timed_send(t, post(l.url(), body), d);
    YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
    CHECK(tr.r.core.status == 200);
    CHECK(within_hard_end(tr, d));
    const auto cs = settled(l, 1);
    INFO(describe(cs));
    REQUIRE(cs.size() == 1);
    CHECK(cs[0].body_complete);
}

// ── R7, R8, R5: the guard decides the release, never the outcome ─────────────

TEST_CASE("outbound_transport: a success whose drain wait times out returns the CLEAN core (R7)",
          "[outbound_transport]") {
    // TIMING: the aborted run waits at most clamp(D_drain) = 250 ms and returns by D + 500 ms.
    fv::Response r413;
    r413.status = 413;
    // A: the server reads everything and answers 413: CLEAN.
    fv::Listener la{scripted({fv::Script::respond(r413)})};
    // B: the same answer on the head only, 256 KiB still unacknowledged: ABORT_UNACKED_TIMEOUT.
    fv::Script sb = fv::Script::respond(r413);
    sb.read = fv::Read::Head;
    sb.after = fv::After::Hold;
    fv::ListenerOptions ob_opts = scripted({sb});
    ob_opts.rcvbuf = 16384;
    fv::Listener lb{ob_opts};
    REQUIRE(la.ok());
    REQUIRE(lb.ok());
    ob::HttplibOutboundTransport t(test_config());
    const auto body = body_of_size(256 * 1024);

    const auto a = timed_send(t, post(la.url(), body), deadline_in(3s));
    const auto db = deadline_in(3s);
    const auto b = timed_send(t, post(lb.url(), body), db);

    YUZU_CHECK_SEND(a.r, O::Definite, R::Complete);
    YUZU_CHECK_SEND(b.r, O::Definite, R::Complete); // non-2xx early final: unchanged (T9e ruling)
    CHECK(a.r.release.decision.clean());
    CHECK(b.r.release.decision.reason == ob::CleanReason::AbortUnackedTimeout);
    CHECK(a.r.core == b.r.core); // the wait and the decision never change the result
    CHECK(b.r.release.decision.budget <= Ms(250));
    CHECK(b.r.release.abortive);
    CHECK(b.r.release.annotation == ob::ReleaseAnnotation::None);
    CHECK_FALSE(a.r.release.abortive);
    CHECK(within_hard_end(b, db));
}

TEST_CASE("outbound_transport: guard reason codes are logged; CLEAN TLS with a late close_notify "
          "(R5, R8)",
          "[outbound_transport]") {
    SECTION("R8: CLEAN, the late close_notify draws RST_AFTER_CLEAN, outcome Complete") {
        auto s = fv::Script::ok("ok");
        s.after = fv::After::LateCloseNotify;
        s.late_close_delay = Ms(20); // inside the 250 ms drain
        fv::Listener l{scripted({s}, /*tls=*/true)};
        REQUIRE(l.ok());
        ob::HttplibOutboundTransport t(test_config(), fixed_lookup({"127.0.0.1"}),
                                       std::make_shared<net::ResolverPool>());
        const auto tr = timed_send(t, request(l.host_url()), deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
        CHECK(tr.r.core.response_body == "ok");
        CHECK(tr.r.release.decision.clean()); // the RST never changes the decision ...
        // ... and is reported on the result itself, not only in the log.
        CHECK(tr.r.release.annotation == ob::ReleaseAnnotation::RstAfterClean);
        CHECK(tr.r.release.drain_end == ob::DrainEnd::RstObserved);
        const auto cs = settled(l, 1);
        INFO(describe(cs));
        REQUIRE(cs.size() == 1);
        CHECK(cs[0].tls_handshake_done);
        CHECK(cs[0].close_notify_sent);
        CHECK(cs[0].peer_reset); // the kernel RST the known limit describes (requirement 8)
    }
    SECTION("R5: the code is logged on CLEAN and on abort, the reason with it") {
        fv::Response r413;
        r413.status = 413;
        fv::Script fit = fv::Script::respond(r413);
        fit.read = fv::Read::Head;
        fit.after = fv::After::Hold;
        fv::ListenerOptions o =
            scripted({fv::Script::ok(), fv::Script::reset_after(fv::Read::Head), fit});
        o.rcvbuf = 16384;
        fv::Listener l{o};
        REQUIRE(l.ok());
        ob::HttplibOutboundTransport t(test_config());
        // One capture per send: LogCapture::text() is read only after stop(). The transport's
        // spdlog calls (log_result(), send_call()) all run on the calling thread inside send(), and
        // the fake vendor does not use spdlog, so nothing writes to the stream while it is read.
        // Each capture holds only its own send's lines.
        const auto says = [](const std::string& text, std::string_view needle) {
            return text.find(needle) != std::string::npos;
        };

        ob::SendResult clean;
        std::string clean_log;
        {
            yuzu::test::LogCapture logs;
            clean = t.send(post(l.url(), "{}"), deadline_in(3s));
            logs.stop();
            clean_log = logs.text();
        }
        YUZU_CHECK_SEND(clean, O::Definite, R::Complete);
        REQUIRE(clean.release.decision.clean());
        CHECK(says(clean_log, ob::clean_reason_name(clean.release.decision.reason)));
        CHECK(says(clean_log, ob::reason_name(clean.core.reason)));

        ob::SendResult reset;
        std::string reset_log;
        {
            yuzu::test::LogCapture logs;
            reset = t.send(post(l.url(), "{}"), deadline_in(3s));
            logs.stop();
            reset_log = logs.text();
        }
        CHECK(reset.core.outcome == O::Ambiguous);
        CHECK(reset.release.decision.reason == ob::CleanReason::NotMarked);
        CHECK(says(reset_log, "ABORT_NOT_MARKED"));
        CHECK(says(reset_log, ob::reason_name(reset.core.reason)));

        ob::SendResult unacked;
        std::string unacked_log;
        {
            yuzu::test::LogCapture logs;
            unacked = t.send(post(l.url(), body_of_size(256 * 1024)), deadline_in(3s));
            logs.stop();
            unacked_log = logs.text();
        }
        YUZU_CHECK_SEND(unacked, O::Definite, R::Complete);
        CHECK(unacked.release.decision.reason == ob::CleanReason::AbortUnackedTimeout);
        CHECK(says(unacked_log, "ABORT_UNACKED_TIMEOUT"));
    }
}

// ── R11: the wire request ────────────────────────────────────────────────────

TEST_CASE("outbound_transport: no Expect on the wire, identity, one connection (R11, E2-empty)",
          "[outbound_transport]") {
    fv::ListenerOptions o = scripted({});
    o.fallback = fv::Script::ok();
    o.fallback.continue_100 = fv::Continue100::IfExpected; // would answer 100 if asked
    fv::Listener l{o};
    REQUIRE(l.ok());
    ob::HttplibOutboundTransport t(test_config(), fixed_lookup({"127.0.0.1"}),
                                   std::make_shared<net::ResolverPool>());
    const std::string body = body_of_size(2048); // over httplib's 1024 B auto-Expect threshold
    auto req = post(l.host_url("/hook?a=1"), body, "application/json");
    req.headers.emplace_back("X-Yuzu-Test", "1");
    const auto tr = timed_send(t, req, deadline_in(3s));
    YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
    const auto cs = settled(l, 1);
    INFO(describe(cs));
    REQUIRE(cs.size() == 1);
    const auto h = lower(cs[0].request_head);
    INFO(cs[0].request_head);
    CHECK(h.rfind("post /hook?a=1 http/1.1\r\n", 0) == 0);
    CHECK(h.find("100-continue") == std::string::npos);
    CHECK_FALSE(cs[0].expect_100);
    CHECK_FALSE(cs[0].sent_100);
    CHECK(h.find("accept-encoding: identity\r\n") != std::string::npos);
    CHECK(h.find("host: vendor.test:" + std::to_string(l.port()) + "\r\n") != std::string::npos);
    CHECK(h.find("content-type: application/json\r\n") != std::string::npos);
    CHECK(h.find("x-yuzu-test: 1\r\n") != std::string::npos);
    CHECK(cs[0].declared_content_length == body.size());
    CHECK(cs[0].body_complete);
    CHECK(cs[0].body_bytes_received == body.size());
    check_kernel_view_plain(cs[0]);
    CHECK(*cs[0].kernel_bytes_received >= cs[0].request_head.size() + body.size());
}

TEST_CASE("outbound_transport: an encoded path and a non-empty query go on the wire unchanged "
          "(A-PE1)",
          "[outbound_transport]") {
    // The transport sends targets that are already encoded and checked, so httplib must not
    // re-encode them. httplib 0.59.0 defaults path_encode_ = true (httplib.h:3000), and
    // encode_request_target (httplib.h:9069-9098) then changes the bytes:
    //  - encode_path turns the literal '+' in the PATH into "%2B" (httplib.h:5845);
    //  - normalize_query_string decodes then re-encodes the QUERY (httplib.h:9043-9064), so
    //    "%20" can leave as "+", and the literal '+' (decoded as a space) changes too.
    // So without cli.set_path_encode(false) at the construction site, the request line the
    // server reads differs from PreparedRequest's target, and this case fails on the first CHECK
    // below. The path holds a literal '+', so the case fails even if the query normalisation were
    // to round-trip.
    const std::string target = "/p%20a%2Bb+c%25d%C3%A9/x?q=%20x%2By+z%25w%C3%A9&k=v+w";
    const std::string method = GENERATE(std::string("GET"), std::string("POST"));
    const bool by_name = GENERATE(false, true);
    CAPTURE(method, by_name);
    fv::Listener l;
    REQUIRE(l.ok());
    ob::HttplibOutboundTransport t(test_config(), fixed_lookup({"127.0.0.1"}),
                                   std::make_shared<net::ResolverPool>());
    const auto url = by_name ? l.host_url(target) : l.url(target);
    const auto tr =
        timed_send(t, request(url, method, method == "POST" ? "{}" : ""), deadline_in(3s));
    YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
    const auto cs = settled(l, 1);
    INFO(describe(cs));
    REQUIRE(cs.size() == 1);
    const auto& head = cs[0].request_head;
    const auto eol = head.find("\r\n");
    REQUIRE(eol != std::string::npos);
    CHECK(head.substr(0, eol) == method + " " + target + " HTTP/1.1");
}

TEST_CASE("outbound_transport: tcp_nodelay on and off, latency recorded (R11)",
          "[outbound_transport]") {
    // TIMING: recorded only (WARN); asserted only that every call is Definite.
    fv::Listener l;
    REQUIRE(l.ok());
    for (const bool nodelay : {true, false}) {
        auto cfg = test_config();
        cfg.tcp_nodelay = nodelay;
        ob::HttplibOutboundTransport t(cfg);
        std::vector<long> us;
        for (int i = 0; i < 10; ++i) {
            const auto tr = timed_send(t, post(l.url(), body_of_size(4096)), deadline_in(3s));
            YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
            us.push_back(static_cast<long>(std::chrono::duration_cast<std::chrono::microseconds>(
                                               tr.returned_at - tr.started_at)
                                               .count()));
        }
        std::sort(us.begin(), us.end());
        WARN("tcp_nodelay=" << nodelay << " median " << us[us.size() / 2] << " us, max "
                            << us.back() << " us (4 KiB POST, loopback)");
    }
}

// ── M4 / T8a-d analogues: one connection, never a silent resend ──────────────

TEST_CASE("outbound_transport: a resend is never made and never reads as NotSent (M4, T8a-d, T8f)",
          "[outbound_transport]") {
    struct Case {
        const char* name;
        bool tls;
        fv::Script script;
        std::size_t body;
        int rcvbuf;
        bool request_bytes_expected;
        /// Wait this long in the header writer, before the first request byte is written. T8d is
        /// about a peer whose close_notify is already there when the request is written. With
        /// TLS 1.3 the client finishes its handshake first, so without the wait the first write
        /// races the alert and wins (measured: the request head, or the whole request, goes out
        /// on every run). The spike's TLS runs were pinned to TLS 1.2.
        Ms alert_settle;
    };
    auto t8b = fv::Script::close_notify_after(fv::Read::Request);
    t8b.max_body = 64 * 1024;
    auto t8c = fv::Script::close_notify_after(fv::Read::Request);
    t8c.close_listener_after_read = true;
    const auto c = GENERATE_COPY(
        Case{"T8a close_notify after the request", true,
             fv::Script::close_notify_after(fv::Read::Request), 512, 0, true, Ms(0)},
        Case{"T8b close_notify mid-body", true, t8b, 512 * 1024, 16384, true, Ms(0)},
        Case{"T8c reconnect refused", true, t8c, 512, 0, true, Ms(0)},
        Case{"T8d close_notify before the request", true,
             fv::Script::close_notify_after(fv::Read::Nothing), 512, 0, false, Ms(200)},
        Case{"T8f plain FIN after the request", false, fv::Script::fin_after(fv::Read::Request),
             512, 0, true, Ms(0)});
    CAPTURE(c.name);
    fv::ListenerOptions o = scripted({c.script}, c.tls);
    o.rcvbuf = c.rcvbuf;
    fv::Listener l{o};
    REQUIRE(l.ok());
    ob::HttplibOutboundTransport t(
        config_pausing_at(ob::TransportHook::HeaderWriter, c.alert_settle),
        fixed_lookup({"127.0.0.1"}), std::make_shared<net::ResolverPool>());
    const auto d = deadline_in(3000ms);
    const auto tr = timed_send(t, post(l.host_url(), body_of_size(c.body)), d);
    CHECK(tr.r.core.outcome == O::Ambiguous);
    CHECK(one_of(tr.r.core.reason,
                 {R::ReconnectRefused, R::ErrorAfterHeaderWriter, R::ErrorNotAllowListed}));
    CHECK(within_hard_end(tr, d));
    const auto cs = settled(l, 1);
    INFO(describe(cs));
    CHECK(l.accepted() == 1); // the request was on the wire at most once
    REQUIRE(cs.size() == 1);
    if (c.request_bytes_expected) {
        CHECK(cs[0].app_bytes_received > 0);
    } else {
        // The stage-1 result: OpenSSL refuses the write once the peer's close_notify has arrived,
        // so no byte of the request leaves. (The spec requires only one connection and an
        // Ambiguous result: the M4 / T8a-d row of the test trace. This line is the spike's
        // observation.)
        CHECK(cs[0].app_bytes_received == 0);
        CHECK(cs[0].app_bytes_at_action == 0);
    }
}

// ── A-G4 rev 1: the guard refuses every adopt after the header writer ───────────

TEST_CASE("outbound_transport: a socket after the header writer is refused by the guard, never "
          "NotSent (A-G4 rev 1)",
          "[outbound_transport]") {
    // The transport calls guard.mark_request_written() on entry to its header writer and has no
    // refusal path of its own, so the refusal is the guard's: ReleaseRecord::resend_refused. Rows
    // are the T8 shapes in which httplib may open a second socket after the request went out. Where
    // it does (the SocketOptions hook ran twice), the guard must have refused it; the request
    // reaches the server once and the call is never NotSent and never CLEAN.
    struct Case {
        const char* name;
        bool tls;
        fv::Script script;
        std::size_t body;
        int rcvbuf;
    };
    auto t8b = fv::Script::close_notify_after(fv::Read::Request);
    t8b.max_body = 64 * 1024;
    auto t8c = fv::Script::close_notify_after(fv::Read::Request);
    t8c.close_listener_after_read = true;
    const auto c = GENERATE_COPY(Case{"T8a close_notify after the request", true,
                                      fv::Script::close_notify_after(fv::Read::Request), 512, 0},
                                 Case{"T8b close_notify mid-body", true, t8b, 512 * 1024, 16384},
                                 Case{"T8c listener closed after the read", true, t8c, 512, 0},
                                 Case{"T8f plain FIN after the request", false,
                                      fv::Script::fin_after(fv::Read::Request), 512, 0});
    CAPTURE(c.name);
    fv::ListenerOptions o = scripted({c.script}, c.tls);
    o.rcvbuf = c.rcvbuf;
    fv::Listener l{o};
    REQUIRE(l.ok());
    auto sockets = std::make_shared<std::atomic<int>>(0);
    auto cfg = test_config();
    cfg.fault_hook = [sockets](ob::TransportHook h) {
        if (h == ob::TransportHook::SocketOptions)
            sockets->fetch_add(1);
    };
    ob::HttplibOutboundTransport t(cfg, fixed_lookup({"127.0.0.1"}),
                                   std::make_shared<net::ResolverPool>());
    const auto d = deadline_in(3000ms);
    const auto tr = timed_send(t, post(l.host_url(), body_of_size(c.body)), d);
    CHECK(tr.r.core.outcome == O::Ambiguous); // the request may have left: never NotSent
    CHECK_FALSE(tr.r.release.adopt_failed);   // a refusal is not a failed adopt (A-S2 is separate)
    CHECK_FALSE(tr.r.release.decision.clean());
    CHECK(within_hard_end(tr, d));
    (void)settled(l, 1);
    CHECK(l.accepted() == 1); // one connection: the request was on the wire at most once
    if (sockets->load() >= 2) {
        // httplib asked for a second socket: the guard refused it and said so.
        CHECK(tr.r.release.resend_refused);
        CHECK(tr.r.core.reason == R::ReconnectRefused);
        CHECK(tr.r.release.decision.reason == ob::CleanReason::NotMarked);
    } else {
        WARN("httplib opened no second socket in this row: the refusal is not exercised here ("
             << c.name << ")");
        CHECK_FALSE(tr.r.release.resend_refused);
    }
}

// ── A-G6, A-S4 rev 3: the guard gets the classifier's response_complete ──────────

TEST_CASE("outbound_transport: a complete response of any final status may release CLEAN (A-G6)",
          "[outbound_transport]") {
    // mark_clean refuses CLEAN with AbortResponseIncomplete unless DrainParams::response_complete
    // is true, and the transport passes the classifier's own value, not a constant.
    const int status = GENERATE(200, 201, 404, 500);
    CAPTURE(status);
    fv::Response r;
    r.status = status;
    r.body = "ok";
    fv::Listener l{scripted({fv::Script::respond(r)})};
    REQUIRE(l.ok());
    ob::HttplibOutboundTransport t(test_config());
    const auto tr = timed_send(t, post(l.url(), "{}"), deadline_in(3s));
    YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
    CHECK(tr.r.core.status == status);
    CHECK(tr.r.release.decision.reason != ob::CleanReason::AbortResponseIncomplete);
    CHECK(tr.r.release.decision.reason != ob::CleanReason::NotMarked); // mark_clean ran
    CHECK(tr.r.release.decision.clean());
}

TEST_CASE("outbound_transport: a final 1xx is never a complete response (A-S4 rev 3)",
          "[outbound_transport]") {
    // A 1xx status is interim: classify's response_complete needs status >= 200, so a final 199
    // read with send() true is Ambiguous (never Definite) and the guard releases abortively (the
    // transport does not call mark_clean for it). The status itself is kept as read.
    fv::Response r;
    r.status = 199;
    r.reason = "Interim";
    r.body = "";
    fv::Listener l{scripted({fv::Script::respond(r)})};
    REQUIRE(l.ok());
    ob::HttplibOutboundTransport t(test_config());
    const auto tr = timed_send(t, post(l.url(), "{}"), deadline_in(3s));
    CHECK(tr.r.core.outcome == O::Ambiguous);
    CHECK(tr.r.core.reason == R::ErrorNotAllowListed);
    CHECK(tr.r.release.decision.reason == ob::CleanReason::NotMarked);
    CHECK_FALSE(tr.r.release.decision.clean());
    const auto cs = settled(l, 1);
    INFO(describe(cs));
    CHECK(l.accepted() == 1);
}

TEST_CASE("outbound_transport: no status is stored as 0, in one place (A-NS0)",
          "[outbound_transport]") {
    SECTION("a status below 100 is no status: Ambiguous, status 0, never NotSent") {
        fv::Response r;
        r.raw = true;
        r.raw_prefix = "HTTP/1.1 099 Odd\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        fv::Listener l{scripted({fv::Script::respond(r)})};
        REQUIRE(l.ok());
        ob::HttplibOutboundTransport t(test_config());
        const auto tr = timed_send(t, post(l.url(), "{}"), deadline_in(3s));
        CHECK(tr.r.core.outcome == O::Ambiguous); // the request went out: not NotSent, not Definite
        CHECK(tr.r.core.status == 0);
        CHECK_FALSE(tr.r.release.decision.clean());
    }
    SECTION("a pre-write failure keeps status 0 and stays NotSent PreWriteError") {
        fv::RefusedPort rp;
        REQUIRE(rp.ok());
        ob::HttplibOutboundTransport t(test_config());
        const auto tr = timed_send(
            t, post("http://127.0.0.1:" + std::to_string(rp.port()) + "/", "{}"), deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::NotSent, R::PreWriteError);
        CHECK(tr.r.core.status == 0); // httplib's -1 never leaves the transport
    }
}

// ── Follow-up from 0.2a: a socket in TCP_CLOSE after data ────────────────────────

TEST_CASE("outbound_transport: a socket that read data and is already in TCP_CLOSE is not "
          "labelled CLEAN (0.2a follow-up)",
          "[outbound_transport]") {
    // The guard's J.3 reading treats TCP_SYN_SENT and TCP_CLOSE as "never connected" and reads 0
    // unacked payload, so a socket the peer reset after the response would be released as
    // CLEAN_IMMEDIATE. The server answers 404 (a non-2xx final stays Definite whatever the ack
    // sample says, T9e) and RSTs at once; the response handler waits 300 ms, so the reset has been
    // processed and the ack sample reads TCP_CLOSE. The transport must then not ask for a CLEAN
    // close (a fix in outbound_transport.cpp, never in the guard): mark_clean is not called, the
    // release is NotMarked and abortive, and the outcome stays Definite. A 2xx here would end
    // FinalMidBody (A-NS2 rev 1) and judge nothing. A reset that arrives after the ack sample is
    // not seen by the transport's check and is not tested here.
    const int run = GENERATE(0, 1, 2, 3, 4);
    CAPTURE(run);
    fv::Response r;
    r.status = 404;
    r.body = "no";
    auto s = fv::Script::respond(r);
    s.after = fv::After::Reset;
    fv::Listener l{scripted({s})};
    REQUIRE(l.ok());
    ob::HttplibOutboundTransport t(config_pausing_at_response_handler(300ms));
    const auto tr = timed_send(t, post(l.url(), "{}"), deadline_in(3s));
    const auto& dec = tr.r.release.decision;
    INFO("outcome " << static_cast<int>(tr.r.core.outcome) << " reason "
                    << ob::reason_name(tr.r.core.reason) << " guard "
                    << ob::clean_reason_name(dec.reason) << " state at mark " << dec.at_mark.state
                    << " outq " << dec.at_mark.outq << " state at release "
                    << tr.r.release.at_release.state);
    YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
    CHECK(tr.r.core.status == 404);
    CHECK(dec.reason == ob::CleanReason::NotMarked);
    CHECK_FALSE(dec.clean());
    CHECK(ob::never_connected(tr.r.release.at_release.state));
    CHECK(tr.r.release.abortive);
}

// ── S8, NB2: encoded bodies ──────────────────────────────────────────────────

TEST_CASE("outbound_transport: a non-identity body is never handed over (S8, A-NB2)",
          "[outbound_transport]") {
    struct Case {
        int status;
        const char* encoding;
        O outcome;
        R reason;
    };
    const auto c = GENERATE(Case{200, "br", O::EffectAssumed, R::SuccessBodyEncoded},
                            Case{200, "gzip", O::EffectAssumed, R::SuccessBodyEncoded},
                            Case{201, "identity, br", O::EffectAssumed, R::SuccessBodyEncoded},
                            Case{500, "br", O::Definite, R::Complete},
                            Case{200, "Identity", O::Definite, R::Complete});
    CAPTURE(c.status, c.encoding);
    fv::Response r;
    r.status = c.status;
    r.headers = {{"Content-Encoding", c.encoding}};
    r.body = std::string("\x1f\x8b\x08\x00not-really-compressed", 25);
    fv::Listener l{scripted({fv::Script::respond(r)})};
    REQUIRE(l.ok());
    ob::HttplibOutboundTransport t(test_config());
    const auto tr = timed_send(t, post(l.url(), "{}"), deadline_in(3s));
    YUZU_CHECK_SEND(tr.r, c.outcome, c.reason);
    CHECK(tr.r.core.status == c.status);
    const bool identity = std::string(c.encoding) == "Identity";
    CHECK(tr.r.core.body_not_identity == !identity);
    if (identity)
        CHECK(tr.r.core.response_body == r.body);
    else
        CHECK(tr.r.core.response_body.empty()); // A-NB2b: discarded, never decoded
    const auto cs = settled(l, 1);
    INFO(describe(cs));
    REQUIRE(cs.size() == 1);
    CHECK(cs[0].response_complete); // the read was allowed to finish
}

TEST_CASE("outbound_transport: conflicting Content-Length on a 2xx is EffectAssumed (R-a2 N5)",
          "[outbound_transport]") {
    fv::Listener l{scripted({fv::Script::conflicting_content_length(200)})};
    REQUIRE(l.ok());
    ob::HttplibOutboundTransport t(test_config());
    const auto tr = timed_send(t, request(l.url()), deadline_in(3s));
    // A 2xx status line was read, then the head was refused (RFC 9110 §8.6): Q1.
    YUZU_CHECK_SEND(tr.r, O::EffectAssumed, R::SuccessBodyReadFailed);
    CHECK(tr.r.core.outcome != O::Definite);
    CHECK(tr.r.core.response_body.empty());
}

TEST_CASE("outbound_transport: body == cap is Definite, cap + 1 is SuccessOverCap (A-NS5)",
          "[outbound_transport]") {
    constexpr std::size_t kCap = 1024 * 1024; // OutboundBodyCap::StatusOnly
    for (const std::size_t n : {kCap, kCap + 1}) {
        CAPTURE(n);
        fv::Response r;
        r.filler_bytes = n;
        fv::Listener l{scripted({fv::Script::respond(r)})};
        REQUIRE(l.ok());
        ob::HttplibOutboundTransport t(test_config());
        const auto tr = timed_send(t, request(l.url()), deadline_in(5s));
        CHECK(tr.r.core.status == 200);
        if (n == kCap) {
            YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
            CHECK(tr.r.core.response_body.size() == kCap);
        } else {
            YUZU_CHECK_SEND(tr.r, O::EffectAssumed, R::SuccessOverCap);
            CHECK(tr.r.core.response_body.size() <= kCap);
        }
    }
}

// ── T10: Digest challenges ───────────────────────────────────────────────────

TEST_CASE("outbound_transport: 401 Digest and 407 are returned as is, one request (T10)",
          "[outbound_transport]") {
    const int code = GENERATE(401, 407);
    CAPTURE(code);
    fv::Listener l{scripted({fv::Script::digest_challenge(code)})};
    REQUIRE(l.ok());
    ob::HttplibOutboundTransport t(test_config());
    const auto tr = timed_send(t, post(l.url(), "{}"), deadline_in(3s));
    YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
    CHECK(tr.r.core.status == code);
    const auto cs = settled(l, 1);
    INFO(describe(cs));
    CHECK(l.accepted() == 1);
    REQUIRE(cs.size() == 1);
    // One request on the one connection: no answer to the challenge was sent.
    CHECK(cs[0].app_bytes_received == cs[0].request_head.size() + 2);
}

// ── S12: an exception after a client exists ──────────────────────────────────

TEST_CASE("outbound_transport: a throw in a hook is ExceptionDuringSend, no second address, "
          "nothing left behind (S12, G5)",
          "[outbound_transport]") {
    const auto hook = GENERATE(ob::TransportHook::SocketOptions, ob::TransportHook::HeaderWriter,
                               ob::TransportHook::UploadProgress);
    CAPTURE(static_cast<int>(hook));
    fv::Listener l;
    REQUIRE(l.ok());
    PendingCounter second("127.0.0.2", l.port());
    REQUIRE(second.ok());
    auto cfg = test_config();
    cfg.fault_hook = [hook](ob::TransportHook h) {
        if (h == hook)
            throw std::runtime_error("injected");
    };
    ob::HttplibOutboundTransport t(cfg, fixed_lookup({"127.0.0.1", "127.0.0.2"}),
                                   std::make_shared<net::ResolverPool>());
    const auto threads0 = thread_count();
    const auto fds0 = fd_count();

    const auto tr = timed_send(t, post(l.host_url(), body_of_size(4096)), deadline_in(3s));
    YUZU_CHECK_SEND(tr.r, O::Ambiguous, R::ExceptionDuringSend);
    CHECK(tr.r.attempts == 1);
    CHECK(tr.r.release.decision.reason == ob::CleanReason::NotMarked);

    if (l.accepted() > 0)
        (void)l.wait_for_finished(l.accepted(), kSettle);
    std::this_thread::sleep_for(kQuiet);
    const auto seen = second.drain();
    CHECK(seen.connections == 0);
    CHECK(seen.bytes == 0);
    // G5 on the exception path: the watchdog thread is joined and every descriptor closed.
    CHECK(back_to(threads0, fds0));
}

// ── G5: nothing left after a send ────────────────────────────────────────────

TEST_CASE("outbound_transport: no thread or descriptor is left after send (G5)",
          "[outbound_transport]") {
    struct Case {
        const char* name;
        bool tls;
        fv::Script script;
    };
    const auto c = GENERATE(Case{"definite", false, fv::Script::ok()},
                            Case{"ambiguous (RST)", false, fv::Script::reset_after(fv::Read::Head)},
                            Case{"tls definite", true, fv::Script::ok()},
                            Case{"effect_assumed (truncated)", false, [] {
                                     fv::Response r;
                                     r.body = std::string(500, 't');
                                     r.declared_length = 1000;
                                     auto s = fv::Script::respond(r);
                                     s.after = fv::After::Fin;
                                     return s;
                                 }()});
    CAPTURE(c.name);
    fv::Listener l{scripted({c.script}, c.tls)};
    REQUIRE(l.ok());
    ob::HttplibOutboundTransport t(test_config()); // literal URL: no resolver thread involved
    // Warm-up (the PKI, OpenSSL's own state, the fixture's first thread), then the baseline.
    {
        fv::Listener warm{scripted({}, c.tls)};
        REQUIRE(warm.ok());
        (void)t.send(request(warm.url()), deadline_in(3s));
        (void)warm.wait_for_finished(1, kSettle);
    }
    const auto threads0 = thread_count();
    const auto fds0 = fd_count();
    const auto r = t.send(post(l.url(), "{}"), deadline_in(3s));
    CHECK(r.core.outcome != O::NotSent);
    (void)l.wait_for_finished(1, kSettle);
    CHECK(back_to(threads0, fds0));
    INFO("threads " << thread_count() << " (baseline " << threads0 << "), fds " << fd_count()
                    << " (baseline " << fds0 << ")");
    {
        fv::RefusedPort rp;
        REQUIRE(rp.ok());
        const auto t1 = thread_count();
        const auto f1 = fd_count();
        const auto refused =
            t.send(request("http://127.0.0.1:" + std::to_string(rp.port()) + "/"), deadline_in(3s));
        YUZU_CHECK_SEND(refused, O::NotSent, R::PreWriteError);
        CHECK(back_to(t1, f1));
    }
}

// ── N6, N11: SSLLoadingCerts, literal hosts ──────────────────────────────────

TEST_CASE("outbound_transport: SSLLoadingCerts is NotSent and tries no second address (N6)",
          "[outbound_transport]") {
    fv::ListenerOptions o;
    o.tls = true;
    fv::Listener l{o};
    REQUIRE(l.ok());
    PendingCounter second("127.0.0.2", l.port());
    REQUIRE(second.ok());
    auto cfg = test_config();
    cfg.ca_cert_path = "/nonexistent/yuzu_test_no_such_ca.pem";
    ob::HttplibOutboundTransport t(cfg, fixed_lookup({"127.0.0.1", "127.0.0.2"}),
                                   std::make_shared<net::ResolverPool>());
    const auto tr = timed_send(t, post(l.host_url(), "{}"), deadline_in(3s));
    YUZU_CHECK_SEND(tr.r, O::NotSent, R::PreWriteError);
    CHECK(tr.r.attempts == 1); // a local failure: the loop does not advance
    std::this_thread::sleep_for(kQuiet);
    const auto seen = second.drain();
    CHECK(seen.connections == 0);
    for (const auto& c : l.connections())
        CHECK(c.app_bytes_received == 0);
}

TEST_CASE("outbound_transport: IPv4 and IPv6 literal hosts need no lookup (N11)",
          "[outbound_transport]") {
    GatedLookup lookup({"127.0.0.1"}, 0ms);
    ob::HttplibOutboundTransport t(test_config(), lookup.fn(),
                                   std::make_shared<net::ResolverPool>());
    SECTION("IPv4") {
        fv::Listener l;
        REQUIRE(l.ok());
        const auto tr = timed_send(t, request(l.url("/v4")), deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
        CHECK(tr.r.attempts == 1);
        const auto cs = settled(l, 1);
        REQUIRE(cs.size() == 1);
        CHECK(lower(cs[0].request_head).find("host: 127.0.0.1:" + std::to_string(l.port())) !=
              std::string::npos);
    }
    SECTION("IPv6") {
        Ipv6OneShot v6;
        if (!v6.ok())
            SKIP("no IPv6 loopback on this host");
        const auto tr = timed_send(t, request("http://[::1]:" + std::to_string(v6.port()) + "/v6"),
                                   deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
        CHECK(tr.r.core.status == 200);
        CHECK(tr.r.core.response_body == "ok");
        CHECK(tr.r.attempts == 1);
        CHECK(v6.accepted() == 1);
        CHECK(v6.head().rfind("GET /v6 HTTP/1.1\r\n", 0) == 0);
    }
    CHECK(lookup.calls() == 0);
}

// ── SIGPIPE (A-NS8) ──────────────────────────────────────────────────────────

TEST_CASE("outbound_transport: a TLS write after the watchdog cut does not kill the process "
          "(A-NS8)",
          "[outbound_transport]") {
    // TIMING: an 8 MiB TLS upload stalls; the cut at D (1 s) leaves the library writing into a
    // shut-down socket. Reaching the next line is the proof; the call ends by D + 500 ms.
    struct sigaction sa {};
    REQUIRE(::sigaction(SIGPIPE, nullptr, &sa) == 0);
    REQUIRE(sa.sa_handler == SIG_IGN); // the binary's set-up (kSigpipeIgnored)
    fv::ListenerOptions o = scripted({fv::Script::stop_reading_after(64 * 1024)}, true);
    o.rcvbuf = 16384;
    fv::Listener l{o};
    REQUIRE(l.ok());
    auto cfg = test_config();
    cfg.write_timeout = std::chrono::seconds(10);
    ob::HttplibOutboundTransport t(cfg, fixed_lookup({"127.0.0.1"}),
                                   std::make_shared<net::ResolverPool>());
    const auto d = deadline_in(1000ms);
    const auto tr = timed_send(t, post(l.host_url(), body_of_size(8u << 20)), d);
    YUZU_CHECK_SEND(tr.r, O::Ambiguous, R::DeadlineExceeded);
    CHECK(within_hard_end(tr, d));
    SUCCEED("the process survived the write after the cut");
}

// ── A-NN9: concurrent calls ──────────────────────────────────────────────────

TEST_CASE("outbound_transport: concurrent sends share no state (A-NN9)", "[outbound_transport]") {
    fv::Listener l;
    REQUIRE(l.ok());
    ob::HttplibOutboundTransport t(test_config());
    constexpr int kThreads = 4;
    std::vector<ob::SendResult> results(kThreads);
    // std::jthread joins in its destructor, so a throw while starting the later threads (or a
    // failing REQUIRE) cannot destroy a joinable thread whose lambda references the locals above.
    std::vector<std::jthread> th;
    th.reserve(kThreads);
    for (int i = 0; i < kThreads; ++i)
        th.emplace_back([&, i] {
            results[static_cast<std::size_t>(i)] =
                t.send(post(l.url("/c" + std::to_string(i)), "{}"), deadline_in(5s));
        });
    th.clear(); // joins every thread before the results are read
    for (const auto& r : results)
        YUZU_CHECK_SEND(r, O::Definite, R::Complete);
    const auto cs = settled(l, kThreads);
    CHECK(cs.size() == static_cast<std::size_t>(kThreads));
}

// ── R5.5: the outcome counter ────────────────────────────────────────────────

TEST_CASE("outbound_transport: the outcome counter is seeded and counted once per send (R5.5)",
          "[outbound_transport]") {
    CHECK(std::vector<std::string>(ob::kSendOutcomeLabels.begin(), ob::kSendOutcomeLabels.end()) ==
          std::vector<std::string>{"not_sent", "ambiguous", "definite", "effect_assumed"});
    CHECK(std::string(ob::kSendOutcomesMetric) == "yuzu_server_outbound_send_outcomes_total");

    yuzu::MetricsRegistry m;
    ob::seed_outbound_send_outcome_metrics(m);
    {
        const auto body = m.serialize();
        INFO(body);
        for (const char* label : ob::kSendOutcomeLabels)
            CHECK(outcome_series(body, label) == 0);
        const auto help = body.find(std::string("# HELP ") + ob::kSendOutcomesMetric + " ");
        REQUIRE(help != std::string::npos);
        const auto eol = body.find('\n', help);
        const auto line = body.substr(help, eol - help);
        CHECK(line.size() > std::string("# HELP ").size() + 41);
        CHECK(std::all_of(line.begin(), line.end(),
                          [](char ch) { return static_cast<unsigned char>(ch) < 0x80; }));
        CHECK(body.find(std::string("# TYPE ") + ob::kSendOutcomesMetric + " counter") !=
              std::string::npos);
    }

    fv::Response br;
    br.headers = {{"Content-Encoding", "br"}};
    br.body = "xx";
    fv::Listener l{scripted(
        {fv::Script::ok(), fv::Script::reset_after(fv::Read::Head), fv::Script::respond(br)})};
    REQUIRE(l.ok());
    ob::HttplibOutboundTransport t(test_config(), {}, {}, &m);
    struct Step {
        ob::PreparedRequest req;
        const char* label;
    };
    const std::vector<Step> steps = {{post(l.url(), "{}"), "definite"},
                                     {request(l.url(), "TRACE"), "not_sent"},
                                     {post(l.url(), "{}"), "ambiguous"},
                                     {post(l.url(), "{}"), "effect_assumed"}};
    std::vector<double> want(ob::kSendOutcomeLabels.size(), 0);
    for (const auto& s : steps) {
        CAPTURE(s.label);
        const auto r = t.send(s.req, deadline_in(3s));
        CHECK(std::string(ob::kSendOutcomeLabels[static_cast<std::size_t>(r.core.outcome)]) ==
              s.label);
        want[static_cast<std::size_t>(r.core.outcome)] += 1;
        const auto body = m.serialize();
        for (std::size_t i = 0; i < want.size(); ++i) {
            CAPTURE(ob::kSendOutcomeLabels[i]);
            CHECK(outcome_series(body, ob::kSendOutcomeLabels[i]) == want[i]);
        }
    }
}

// ── M1: a Transfer-Encoding that does not end in chunked, with Content-Length: 0 ──────────────

TEST_CASE("outbound_transport: a non-chunked Transfer-Encoding with Content-Length: 0 is never a "
          "complete response (M1)",
          "[outbound_transport]") {
    // httplib 0.59.0 tolerates Content-Length: 0 next to a Transfer-Encoding (has_conflicting_
    // content_length, httplib.h:8472) and, with that length, reads no body byte, so send() returns
    // true with an empty body. Under RFC 9112 6.3 a response whose final coding is not chunked
    // runs to the close, so the real body is unread and where the response ends is not known.
    // The transport must not call that complete. It reads as the conflicting-length case does
    // (the body read failed after a 2xx; any other status: not allow-listed, ambiguous).
    struct Case {
        int status;
        const char* coding;
        O outcome;
        R reason;
    };
    const auto c = GENERATE(Case{200, "gzip", O::EffectAssumed, R::SuccessBodyReadFailed},
                            Case{201, "chunked, gzip", O::EffectAssumed, R::SuccessBodyReadFailed},
                            Case{500, "gzip", O::Ambiguous, R::ErrorNotAllowListed});
    CAPTURE(c.status, c.coding);
    fv::Response r;
    r.status = c.status;
    r.headers = {{"Transfer-Encoding", c.coding}, {"Content-Length", "0"}};
    r.framing = fv::Framing::CloseDelimited; // adds no length header: the body runs to the close
    r.body = "bytes after the head that a Content-Length of 0 hides";
    fv::Listener l{scripted({fv::Script::respond(r)})};
    REQUIRE(l.ok());
    ob::HttplibOutboundTransport t(test_config());
    const auto tr = timed_send(t, request(l.url()), deadline_in(3s));
    YUZU_CHECK_SEND(tr.r, c.outcome, c.reason);
    CHECK(tr.r.core.outcome != O::Definite);
    CHECK(tr.r.core.status == c.status);
    CHECK(tr.r.core.response_body.empty());
    CHECK_FALSE(tr.r.release.decision.clean()); // never offered to the guard as a CLEAN close
}

TEST_CASE("outbound_transport: a chunked response with Content-Length: 0 is still read as chunked "
          "(M1 control)",
          "[outbound_transport]") {
    // The same header pair with chunked as the final coding is not the M1 case: httplib frames the
    // body by the chunks and ignores the length.
    fv::Response r;
    r.headers = {{"Content-Length", "0"}};
    r.framing = fv::Framing::Chunked;
    r.body = "ok";
    fv::Listener l{scripted({fv::Script::respond(r)})};
    REQUIRE(l.ok());
    ob::HttplibOutboundTransport t(test_config());
    const auto tr = timed_send(t, request(l.url()), deadline_in(3s));
    YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
    CHECK(tr.r.core.response_body == "ok");
}

// ── M2: no request header is written once D has been reached ──────────────────────────────────

TEST_CASE("outbound_transport: a header write after D is refused: NotSent DeadlineDuringConnect, "
          "no byte at the vendor (M2)",
          "[outbound_transport]") {
    // TIMING: the SocketOptions hook runs before the guard's adopt, so a watchdog cut at D finds
    // no socket (a no-op). The hook waits until 20 ms past D; the connect then completes on
    // loopback and httplib calls the header writer, which must find D reached and refuse. If the
    // watchdog's next cut (50 ms after D) lands first, the call ends the same way, so the result
    // is the same on both orders.
    fv::Listener l;
    REQUIRE(l.ok());
    const auto d = deadline_in(500ms);
    auto cfg = test_config();
    cfg.fault_hook = [at = d.at](ob::TransportHook h) {
        if (h == ob::TransportHook::SocketOptions)
            std::this_thread::sleep_until(at + 20ms);
    };
    ob::HttplibOutboundTransport t(cfg, fixed_lookup({"127.0.0.1"}),
                                   std::make_shared<net::ResolverPool>());
    const auto tr = timed_send(t, post(l.host_url(), body_of_size(256)), d);
    INFO("returned " << ms_after_deadline(tr, d) << " ms after D");
    YUZU_CHECK_SEND(tr.r, O::NotSent, R::DeadlineDuringConnect);
    CHECK(tr.r.attempts == 1);
    CHECK(within_hard_end(tr, d));
    if (l.accepted() > 0)
        (void)l.wait_for_finished(l.accepted(), kSettle);
    std::this_thread::sleep_for(kQuiet);
    for (const auto& c : l.connections()) {
        INFO(describe(l.connections()));
        CHECK(c.app_bytes_received == 0);
        CHECK(c.request_head.empty());
    }
}

// ── L1: a declared length within the cap is never over the cap ─────────────────────────────────

TEST_CASE("outbound_transport: a declared length within the cap that fails near the cap is "
          "SuccessTruncated, not SuccessOverCap (L1)",
          "[outbound_transport]") {
    constexpr std::size_t kCap = 1024 * 1024; // OutboundBodyCap::StatusOnly
    // The server promises exactly the cap, sends 100 bytes fewer and closes. The read fails 100
    // bytes short of the cap, within one receive buffer of it. No byte past the cap was promised,
    // so the body is truncated, not over the cap.
    fv::Response r;
    r.declared_length = kCap;
    r.filler_bytes = kCap - 100;
    auto s = fv::Script::respond(r);
    s.after = fv::After::Fin;
    fv::Listener l{scripted({s})};
    REQUIRE(l.ok());
    ob::HttplibOutboundTransport t(test_config());
    const auto tr = timed_send(t, request(l.url()), deadline_in(5s));
    CHECK(tr.r.core.status == 200);
    CHECK(tr.r.core.reason != R::SuccessOverCap);
    YUZU_CHECK_SEND(tr.r, O::EffectAssumed, R::SuccessTruncated);
}

// ── The TLS trust settings of a request ──────────────────────────────────────

namespace {

struct TlsBioFree {
    void operator()(BIO* b) const noexcept { BIO_free(b); }
};
struct TlsX509Free {
    void operator()(X509* x) const noexcept { X509_free(x); }
};

/// The pin of the key in `pem`, made by OpenSSL's own calls (not the module under test): Base64 of
/// the SHA-256 of the SubjectPublicKeyInfo.
std::string spki_pin_of(const std::string& pem) {
    const std::unique_ptr<BIO, TlsBioFree> bio{
        BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()))};
    REQUIRE(bio);
    const std::unique_ptr<X509, TlsX509Free> cert{
        PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr)};
    REQUIRE(cert);
    X509_PUBKEY* key = X509_get_X509_PUBKEY(cert.get());
    REQUIRE(key != nullptr);
    const int n = i2d_X509_PUBKEY(key, nullptr);
    REQUIRE(n > 0);
    std::vector<unsigned char> spki(static_cast<std::size_t>(n));
    unsigned char* p = spki.data();
    REQUIRE(i2d_X509_PUBKEY(key, &p) == n);
    std::array<unsigned char, 32> digest{};
    unsigned int len = 0;
    REQUIRE(EVP_Digest(spki.data(), spki.size(), digest.data(), &len, EVP_sha256(), nullptr) == 1);
    std::array<unsigned char, 64> text{};
    REQUIRE(EVP_EncodeBlock(text.data(), digest.data(), static_cast<int>(digest.size())) == 44);
    return std::string(reinterpret_cast<const char*>(text.data()), 44);
}

/// A well-formed pin that stands for no key a test vendor has.
std::string other_pin() {
    std::array<unsigned char, 32> digest{};
    digest.fill(7);
    std::array<unsigned char, 64> text{};
    REQUIRE(EVP_EncodeBlock(text.data(), digest.data(), static_cast<int>(digest.size())) == 44);
    return std::string(reinterpret_cast<const char*>(text.data()), 44);
}

ob::TlsSettings tls_settings(std::string ca, std::vector<std::string> pins,
                             ob::TlsFloor floor = ob::TlsFloor::Tls12) {
    ob::TlsSettings s;
    s.ca_pem = std::move(ca);
    s.spki_pins = std::move(pins);
    s.min_version = floor;
    return s;
}

std::string canonical_ca(const std::string& pem) {
    const auto r = ob::canonical_ca_bundle(pem);
    REQUIRE(r);
    return *r;
}

fv::ListenerOptions tls_listener(fv::TlsProfile profile = fv::TlsProfile::Valid,
                                 int max_version = 0) {
    fv::ListenerOptions o;
    o.tls = true;
    o.tls_profile = profile;
    o.tls_max_version = max_version;
    return o;
}

ob::PreparedRequest tls_request(const fv::Listener& l, std::optional<ob::TlsSettings> tls) {
    auto r = post(l.host_url(), "{}");
    r.tls = std::move(tls);
    return r;
}

/// The test CA file is the process-wide trust of the baseline config: this config has none, so
/// what a request trusts is only what it brings.
ob::TransportConfig bare_config() {
    auto c = test_config();
    c.ca_cert_path.clear();
    return c;
}

ob::HttplibOutboundTransport make_transport(const ob::TransportConfig& cfg) {
    return ob::HttplibOutboundTransport(cfg, fixed_lookup({"127.0.0.1"}),
                                        std::make_shared<net::ResolverPool>());
}

/// `n` connections reached the vendor and not one carried a request byte.
void expect_no_request_byte(const fv::Listener& l, std::size_t n) {
    const auto cs = settled(l, n);
    INFO(describe(cs));
    REQUIRE(cs.size() == n);
    for (const auto& c : cs) {
        CHECK(c.app_bytes_received == 0);
        CHECK_FALSE(c.head_complete);
        CHECK(c.status_sent == -1);
    }
}

std::size_t count_of(const std::string& text, std::string_view needle) {
    std::size_t n = 0;
    for (auto at = text.find(needle); at != std::string::npos; at = text.find(needle, at + 1))
        ++n;
    return n;
}

} // namespace

TEST_CASE("outbound_transport: a CA bundle of the request is the trust of that send (TLS)",
          "[outbound_transport][outbound_tls_transport]") {
    const auto& pki = fv::shared_test_pki();

    SECTION("the bundle that holds the vendor's authority is accepted, with no process-wide file") {
        fv::Listener l{tls_listener()};
        REQUIRE(l.ok());
        auto t = make_transport(bare_config());
        const auto tr = timed_send(t, tls_request(l, tls_settings(canonical_ca(pki.ca_pem), {})),
                                   deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
        const auto cs = settled(l, 1);
        REQUIRE(cs.size() == 1);
        CHECK(cs[0].tls_handshake_done);
        CHECK(cs[0].head_complete);
    }
    SECTION("a bundle of two authorities is read whole") {
        fv::Listener l{tls_listener()};
        REQUIRE(l.ok());
        auto t = make_transport(bare_config());
        const auto tr = timed_send(
            t, tls_request(l, tls_settings(canonical_ca(pki.untrusted_ca_pem + pki.ca_pem), {})),
            deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
    }
    SECTION("with no setting and no process-wide file the vendor's authority is not trusted") {
        fv::Listener l{tls_listener()};
        REQUIRE(l.ok());
        auto t = make_transport(bare_config());
        const auto tr = timed_send(t, tls_request(l, std::nullopt), deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::NotSent, R::PreWriteError);
        expect_no_request_byte(l, 1);
    }
    SECTION("another authority's bundle refuses the vendor, also where the process-wide file "
            "would accept it") {
        fv::Listener l{tls_listener()};
        REQUIRE(l.ok());
        auto t = make_transport(test_config());
        // Control: with no setting the process-wide file accepts the vendor.
        const auto control = timed_send(t, tls_request(l, std::nullopt), deadline_in(3s));
        YUZU_CHECK_SEND(control.r, O::Definite, R::Complete);
        const auto refused =
            timed_send(t, tls_request(l, tls_settings(canonical_ca(pki.untrusted_ca_pem), {})),
                       deadline_in(3s));
        YUZU_CHECK_SEND(refused.r, O::NotSent, R::PreWriteError);
        const auto cs = settled(l, 2);
        REQUIRE(cs.size() == 2);
        CHECK(cs[0].head_complete);
        CHECK(cs[1].app_bytes_received == 0);
        CHECK_FALSE(cs[1].head_complete);
        CHECK(cs[1].status_sent == -1);
    }
    SECTION("a vendor signed by the bundle's authority but named otherwise is refused") {
        fv::Listener l{tls_listener(fv::TlsProfile::HostnameMismatch)};
        REQUIRE(l.ok());
        auto t = make_transport(bare_config());
        const auto tr = timed_send(t, tls_request(l, tls_settings(canonical_ca(pki.ca_pem), {})),
                                   deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::NotSent, R::PreWriteError);
        expect_no_request_byte(l, 1);
    }
}

TEST_CASE("outbound_transport: key pins are checked in addition to the chain and the name (TLS)",
          "[outbound_transport][outbound_tls_transport]") {
    const auto& pki = fv::shared_test_pki();
    const std::string leaf_pin = spki_pin_of(pki.leaf_cert_pem);
    const std::string ca_pin = spki_pin_of(pki.ca_pem);
    REQUIRE(leaf_pin != ca_pin);
    REQUIRE(leaf_pin != other_pin());

    SECTION("a matching pin, alone or in either place of two") {
        for (const auto& pins :
             {std::vector<std::string>{leaf_pin}, std::vector<std::string>{other_pin(), leaf_pin},
              std::vector<std::string>{leaf_pin, other_pin()}}) {
            CAPTURE(pins.size());
            fv::Listener l{tls_listener()};
            REQUIRE(l.ok());
            auto t = make_transport(test_config());
            const auto tr = timed_send(t, tls_request(l, tls_settings("", pins)), deadline_in(3s));
            YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
        }
    }
    SECTION("a pin that matches nothing refuses the vendor, with one fixed warning") {
        fv::Listener l{tls_listener()};
        REQUIRE(l.ok());
        auto t = make_transport(test_config());
        ob::SendResult r;
        std::string log;
        {
            yuzu::test::LogCapture logs;
            r = t.send(tls_request(l, tls_settings("", {other_pin()})), deadline_in(3s));
            logs.stop();
            log = logs.text();
        }
        YUZU_CHECK_SEND(r, O::NotSent, R::PreWriteError);
        expect_no_request_byte(l, 1);
        CHECK(count_of(log, "no key pin matched the server certificate") == 1);
        CHECK(count_of(log, "vendor.test") >= 1);
        CHECK(log.find(other_pin()) == std::string::npos);
        CHECK(log.find(leaf_pin) == std::string::npos);
    }
    SECTION("the pin of the issuing authority does not match: the vendor's own key is judged") {
        fv::Listener l{tls_listener()};
        REQUIRE(l.ok());
        auto t = make_transport(test_config());
        const auto tr = timed_send(t, tls_request(l, tls_settings("", {ca_pin})), deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::NotSent, R::PreWriteError);
        expect_no_request_byte(l, 1);
    }
    SECTION("a text that is no pin never matches") {
        fv::Listener l{tls_listener()};
        REQUIRE(l.ok());
        auto t = make_transport(test_config());
        const auto tr = timed_send(
            t, tls_request(l, tls_settings("", {"not a pin", leaf_pin + " "})), deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::NotSent, R::PreWriteError);
        expect_no_request_byte(l, 1);
    }
    SECTION("a matching pin does not excuse a wrong host name") {
        fv::Listener l{tls_listener(fv::TlsProfile::HostnameMismatch)};
        REQUIRE(l.ok());
        auto t = make_transport(test_config());
        const auto pinned = spki_pin_of(pki.mismatch_cert_pem);
        const auto unpinned = timed_send(t, tls_request(l, std::nullopt), deadline_in(3s));
        const auto tr = timed_send(t, tls_request(l, tls_settings("", {pinned})), deadline_in(3s));
        YUZU_CHECK_SEND(unpinned.r, O::NotSent, R::PreWriteError);
        YUZU_CHECK_SEND(tr.r, O::NotSent, R::PreWriteError);
        expect_no_request_byte(l, 2);
    }
    SECTION("a matching pin does not excuse a chain the client does not trust") {
        fv::Listener l{tls_listener(fv::TlsProfile::Untrusted)};
        REQUIRE(l.ok());
        auto t = make_transport(test_config());
        const auto pinned = spki_pin_of(pki.untrusted_cert_pem);
        const auto unpinned = timed_send(t, tls_request(l, std::nullopt), deadline_in(3s));
        const auto tr = timed_send(t, tls_request(l, tls_settings("", {pinned})), deadline_in(3s));
        YUZU_CHECK_SEND(unpinned.r, O::NotSent, R::PreWriteError);
        YUZU_CHECK_SEND(tr.r, O::NotSent, R::PreWriteError);
        expect_no_request_byte(l, 2);
    }
    SECTION("a pin and a bundle together: both must hold") {
        fv::Listener l{tls_listener()};
        REQUIRE(l.ok());
        auto t = make_transport(bare_config());
        const auto good = timed_send(
            t, tls_request(l, tls_settings(canonical_ca(pki.ca_pem), {leaf_pin})), deadline_in(3s));
        const auto bad_pin =
            timed_send(t, tls_request(l, tls_settings(canonical_ca(pki.ca_pem), {other_pin()})),
                       deadline_in(3s));
        const auto bad_ca = timed_send(
            t, tls_request(l, tls_settings(canonical_ca(pki.untrusted_ca_pem), {leaf_pin})),
            deadline_in(3s));
        YUZU_CHECK_SEND(good.r, O::Definite, R::Complete);
        YUZU_CHECK_SEND(bad_pin.r, O::NotSent, R::PreWriteError);
        YUZU_CHECK_SEND(bad_ca.r, O::NotSent, R::PreWriteError);
        const auto cs = settled(l, 3);
        REQUIRE(cs.size() == 3);
        CHECK(cs[0].head_complete);
        for (std::size_t i = 1; i < cs.size(); ++i) {
            CHECK(cs[i].app_bytes_received == 0);
            CHECK(cs[i].status_sent == -1);
        }
    }
}

TEST_CASE("outbound_transport: the version floor of a request (TLS)",
          "[outbound_transport][outbound_tls_transport]") {
    SECTION("a floor of 1.3 against a vendor that stops at 1.2 is refused, nothing is sent") {
        fv::Listener l{tls_listener(fv::TlsProfile::Valid, TLS1_2_VERSION)};
        REQUIRE(l.ok());
        auto t = make_transport(test_config());
        const auto tr = timed_send(t, tls_request(l, tls_settings("", {}, ob::TlsFloor::Tls13)),
                                   deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::NotSent, R::PreWriteError);
        const auto cs = settled(l, 1);
        REQUIRE(cs.size() == 1);
        CHECK_FALSE(cs[0].tls_handshake_done);
        CHECK(cs[0].app_bytes_received == 0);
        CHECK(cs[0].status_sent == -1);
    }
    SECTION("a floor of 1.3 against a vendor that speaks 1.3 is accepted") {
        fv::Listener l{tls_listener()};
        REQUIRE(l.ok());
        auto t = make_transport(test_config());
        const auto tr = timed_send(t, tls_request(l, tls_settings("", {}, ob::TlsFloor::Tls13)),
                                   deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
        const auto cs = settled(l, 1);
        REQUIRE(cs.size() == 1);
        CHECK(cs[0].tls_version == "TLSv1.3");
    }
    SECTION("a floor of 1.2 accepts a vendor that stops at 1.2") {
        fv::Listener l{tls_listener(fv::TlsProfile::Valid, TLS1_2_VERSION)};
        REQUIRE(l.ok());
        auto t = make_transport(test_config());
        const auto tr = timed_send(t, tls_request(l, tls_settings("", {}, ob::TlsFloor::Tls12)),
                                   deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
        const auto cs = settled(l, 1);
        REQUIRE(cs.size() == 1);
        CHECK(cs[0].tls_version == "TLSv1.2");
    }
    SECTION("the floor holds beside a bundle and a pin") {
        const auto& pki = fv::shared_test_pki();
        fv::Listener l{tls_listener(fv::TlsProfile::Valid, TLS1_2_VERSION)};
        REQUIRE(l.ok());
        auto t = make_transport(bare_config());
        const auto tr = timed_send(
            t,
            tls_request(l, tls_settings(canonical_ca(pki.ca_pem), {spki_pin_of(pki.leaf_cert_pem)},
                                        ob::TlsFloor::Tls13)),
            deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::NotSent, R::PreWriteError);
        expect_no_request_byte(l, 1);
    }
}

TEST_CASE("outbound_transport: settings with a floor of 1.2 refuse a vendor that stops at 1.1 or "
          "1.0 (TLS)",
          "[outbound_transport][outbound_tls_transport]") {
    // The floor of the settings is the library's own floor: no setting allows a lower version. A
    // client that allows the version completes a handshake with the same vendor (the control), so
    // the refusal is the send's. At OpenSSL's default security level a client refuses TLS 1.1 and
    // 1.0 whatever floor is set, so a floor lowered to 1.1 would not fail this case there; on a
    // system whose configuration sets the level to 0 it would.
    struct Case {
        fv::TlsProfile profile;
        int version;
        const char* name;
    };
    const Case cases[] = {{fv::TlsProfile::Tls11Only, TLS1_1_VERSION, "TLSv1.1"},
                          {fv::TlsProfile::Tls10Only, TLS1_VERSION, "TLSv1"}};
    const auto& pki = fv::shared_test_pki();
    for (const auto& c : cases) {
        INFO(c.name);
        fv::Listener l{tls_listener(c.profile)};
        REQUIRE(l.ok());
        yuzu::test::tls::ProbeOptions po;
        po.min_version = c.version;
        po.max_version = c.version;
        po.security_level = 0;
        po.alpn = "";
        const auto pr = yuzu::test::tls::raw_tls_probe(l.port(), po);
        INFO("control error: " << pr.err_text);
        REQUIRE(pr.handshake_ok);
        REQUIRE(pr.version == c.name);
        REQUIRE(l.wait_for_finished(1, kSettle));

        auto t = make_transport(bare_config());
        const auto tr = timed_send(
            t, tls_request(l, tls_settings(canonical_ca(pki.ca_pem), {}, ob::TlsFloor::Tls12)),
            deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::NotSent, R::PreWriteError);
        const auto cs = settled(l, 2);
        INFO(describe(cs));
        REQUIRE(cs.size() == 2);
        CHECK_FALSE(cs[1].tls_handshake_done);
        CHECK(cs[1].app_bytes_received == 0);
        CHECK_FALSE(cs[1].head_complete);
        CHECK(cs[1].status_sent == -1);
    }
}

TEST_CASE("outbound_transport: the system trust store stays in use unless a bundle replaces it "
          "(TLS)",
          "[outbound_transport][outbound_tls_transport]") {
    // The system store of this test is the file OpenSSL's default-path variables name: it holds
    // the vendor's authority, and nothing else of the process trusts it (no process-wide file).
    // The names are the test authority's own temporary file and a directory that does not exist.
    const auto& pki = fv::shared_test_pki();
    const yuzu::test::ScopedEnv system_file("SSL_CERT_FILE", pki.ca_path);
    const yuzu::test::ScopedEnv system_dir("SSL_CERT_DIR", pki.ca_path + ".dir");
    const std::string leaf_pin = spki_pin_of(pki.leaf_cert_pem);

    SECTION("control: with no setting the system store accepts the vendor") {
        fv::Listener l{tls_listener()};
        REQUIRE(l.ok());
        auto t = make_transport(bare_config());
        const auto tr = timed_send(t, tls_request(l, std::nullopt), deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
    }
    SECTION("a pin alone, or a floor alone, leaves the system store as the chain's trust") {
        fv::Listener l{tls_listener()};
        REQUIRE(l.ok());
        auto t = make_transport(bare_config());
        const auto pinned =
            timed_send(t, tls_request(l, tls_settings("", {leaf_pin})), deadline_in(3s));
        const auto floored = timed_send(
            t, tls_request(l, tls_settings("", {}, ob::TlsFloor::Tls13)), deadline_in(3s));
        YUZU_CHECK_SEND(pinned.r, O::Definite, R::Complete);
        YUZU_CHECK_SEND(floored.r, O::Definite, R::Complete);
    }
    SECTION("a bundle replaces the system store: another authority's bundle refuses the vendor") {
        fv::Listener l{tls_listener()};
        REQUIRE(l.ok());
        auto t = make_transport(bare_config());
        const auto tr =
            timed_send(t, tls_request(l, tls_settings(canonical_ca(pki.untrusted_ca_pem), {})),
                       deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::NotSent, R::PreWriteError);
        expect_no_request_byte(l, 1);
    }
}

TEST_CASE("outbound_transport: settings at their defaults, a plain http address, and settings "
          "that cannot be applied (TLS)",
          "[outbound_transport][outbound_tls_transport]") {
    SECTION("settings at their defaults behave as no settings") {
        fv::Listener l{tls_listener()};
        REQUIRE(l.ok());
        auto t = make_transport(test_config());
        const auto none = timed_send(t, tls_request(l, std::nullopt), deadline_in(3s));
        const auto defaults = timed_send(t, tls_request(l, tls_settings("", {})), deadline_in(3s));
        YUZU_CHECK_SEND(none.r, O::Definite, R::Complete);
        YUZU_CHECK_SEND(defaults.r, O::Definite, R::Complete);
        CHECK(none.r.core == defaults.r.core);
    }
    SECTION("settings are not used for a plain http address") {
        fv::Listener l;
        REQUIRE(l.ok());
        auto t = make_transport(test_config());
        auto r = post(l.url(), "{}");
        r.tls = tls_settings("", {other_pin()}, ob::TlsFloor::Tls13);
        const auto tr = timed_send(t, r, deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
    }
    SECTION("a bundle that cannot be read ends the attempt before a socket exists") {
        fv::Listener l{tls_listener()};
        REQUIRE(l.ok());
        auto t = make_transport(test_config());
        ob::SendResult r;
        std::string log;
        {
            yuzu::test::LogCapture logs;
            r = t.send(tls_request(l, tls_settings("yuzu_test_not_a_bundle", {})), deadline_in(3s));
            logs.stop();
            log = logs.text();
        }
        YUZU_CHECK_SEND(r, O::NotSent, R::LocalResourceUnavailable);
        CHECK(r.attempts == 1);
        CHECK(count_of(log, "the TLS trust settings could not be applied") == 1);
        CHECK(count_of(log, "vendor.test") >= 1);
        CHECK(log.find("yuzu_test_not_a_bundle") == std::string::npos);
        // No connection was made: the vendor sees nothing, not even a handshake.
        std::this_thread::sleep_for(kQuiet);
        CHECK(l.accepted() == 0);
    }
    SECTION("a bundle that holds no authority, and a floor outside the two, are not applied") {
        fv::Listener l{tls_listener()};
        REQUIRE(l.ok());
        auto t = make_transport(test_config());
        const auto leaf_only =
            timed_send(t, tls_request(l, tls_settings(fv::shared_test_pki().leaf_cert_pem, {})),
                       deadline_in(3s));
        const auto odd_floor = timed_send(
            t, tls_request(l, tls_settings("", {}, static_cast<ob::TlsFloor>(9))), deadline_in(3s));
        YUZU_CHECK_SEND(leaf_only.r, O::NotSent, R::LocalResourceUnavailable);
        YUZU_CHECK_SEND(odd_floor.r, O::NotSent, R::LocalResourceUnavailable);
        std::this_thread::sleep_for(kQuiet);
        CHECK(l.accepted() == 0);
    }
}

// ── Our client certificate (TLS) ─────────────────────────────────────────────

namespace yuzu::server::outbound {
/// Reaches the private constructor of an identity that holds nothing.
struct ClientIdentityTestAccess {
    static ClientIdentityPtr nothing() { return ClientIdentityPtr{new ClientIdentity()}; }
};
} // namespace yuzu::server::outbound

namespace {

constexpr const char* kClientKey = "client-a";

/// A vendor that asks for a client certificate and checks it against `authority_pem`. TLS 1.2
/// only, TLS 1.3 only or both, by the two version limits (0: the fixture's own).
fv::ListenerOptions asking_listener(fv::ClientAuth auth, const std::string& authority_pem,
                                    int min_version = 0, int max_version = 0) {
    auto o = tls_listener(fv::TlsProfile::Valid, max_version);
    o.tls_min_version = min_version;
    o.client_auth = auth;
    o.client_ca_pem = authority_pem;
    return o;
}

/// A client chain, its key file in a private folder, and the settings and identity of that pair.
struct ClientFixture {
    ClientPki pki = make_client_pki();
    ClientKeyFolder keys;
    ClientFixture() { keys.put(kClientKey, pki.leaf.key_pem); }
    [[nodiscard]] ob::TlsSettings settings() const { return client_settings(pki, kClientKey); }
    [[nodiscard]] ob::ClientIdentityPtr identity(const ob::TlsSettings& s) const {
        return keys.load(s);
    }
};

ob::PreparedRequest identity_request(const fv::Listener& l, std::optional<ob::TlsSettings> tls,
                                     ob::ClientIdentityPtr identity) {
    auto r = tls_request(l, std::move(tls));
    r.client_identity = std::move(identity);
    return r;
}

} // namespace

TEST_CASE("outbound_transport: the vendor sees our certificate and its intermediate, under TLS 1.2 "
          "and 1.3 (client certificate)",
          "[outbound_transport][outbound_client_certificate]") {
    struct Version {
        int min;
        int max;
        const char* name;
    };
    const Version versions[] = {{0, TLS1_2_VERSION, "TLSv1.2"},
                                {TLS1_3_VERSION, TLS1_3_VERSION, "TLSv1.3"}};
    const ClientFixture fx;
    for (const auto& v : versions) {
        INFO(v.name);
        fv::Listener l{asking_listener(fv::ClientAuth::Required, fx.pki.root.cert_pem, v.min, v.max)};
        REQUIRE(l.ok());
        auto t = make_transport(test_config());
        const auto settings = fx.settings();
        const auto identity = fx.identity(settings);
        // One identity serves more than one send: it is immutable and holds nothing per send.
        for (int i = 0; i < 2; ++i) {
            const auto tr = timed_send(t, identity_request(l, settings, identity), deadline_in(3s));
            YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
        }
        const auto cs = settled(l, 2);
        INFO(describe(cs));
        REQUIRE(cs.size() == 2);
        for (const auto& c : cs) {
            CHECK(c.tls_handshake_done);
            CHECK(c.tls_version == v.name);
            CHECK(c.head_complete);
            REQUIRE(c.client_chain_sha256.size() == 2);
            CHECK(c.client_chain_sha256[0] == fx.pki.leaf_sha256);
            CHECK(c.client_chain_sha256[1] == fx.pki.inter_sha256);
        }
    }
}

TEST_CASE("outbound_transport: a certificate named without an identity, or an identity without one "
          "named, is not sent and nothing is looked up (client certificate)",
          "[outbound_transport][outbound_client_certificate]") {
    const ClientFixture fx;
    fv::Listener l{asking_listener(fv::ClientAuth::Required, fx.pki.root.cert_pem)};
    REQUIRE(l.ok());
    GatedLookup gate({"127.0.0.1"}, Ms(0));
    ob::HttplibOutboundTransport t(test_config(), gate.fn(), std::make_shared<net::ResolverPool>());
    const auto settings = fx.settings();

    // Nothing was looked up and nothing reached the vendor, not even a connection.
    const auto expect_nothing_started = [&] {
        CHECK(gate.calls() == 0);
        std::this_thread::sleep_for(kQuiet);
        CHECK(l.accepted() == 0);
    };

    SECTION("control: a matching pair is looked up and sent") {
        const auto tr =
            timed_send(t, identity_request(l, settings, fx.identity(settings)), deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
        CHECK(gate.calls() == 1);
    }
    SECTION("the settings name a certificate and there is no identity") {
        const auto tr = timed_send(t, identity_request(l, settings, nullptr), deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::NotSent, R::InvalidRequest);
        CHECK(tr.r.attempts == 0);
        expect_nothing_started();
    }
    SECTION("there is an identity and the settings name no certificate") {
        const auto tr = timed_send(
            t, identity_request(l, tls_settings("", {}), fx.identity(settings)), deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::NotSent, R::InvalidRequest);
        CHECK(tr.r.attempts == 0);
        expect_nothing_started();
    }
    SECTION("there is an identity and no settings at all") {
        const auto tr = timed_send(t, identity_request(l, std::nullopt, fx.identity(settings)),
                                   deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::NotSent, R::InvalidRequest);
        CHECK(tr.r.attempts == 0);
        expect_nothing_started();
    }
}

TEST_CASE("outbound_transport: a vendor that refuses our certificate: not sent under TLS 1.2, "
          "never not sent under TLS 1.3 (client certificate)",
          "[outbound_transport][outbound_client_certificate]") {
    const ClientFixture fx;
    const auto other_authority = gwpeer::make_ca("Yuzu Other Client Authority");
    const auto settings = fx.settings();
    const auto identity = fx.identity(settings);
    auto t = make_transport(test_config());

    SECTION("TLS 1.2: the refusal comes before our side of the handshake ends") {
        // Control: the same pair is accepted by a vendor that trusts our authority.
        fv::Listener ok{asking_listener(fv::ClientAuth::Required, fx.pki.root.cert_pem, 0,
                                        TLS1_2_VERSION)};
        REQUIRE(ok.ok());
        const auto control =
            timed_send(t, identity_request(ok, settings, identity), deadline_in(3s));
        YUZU_CHECK_SEND(control.r, O::Definite, R::Complete);

        fv::Listener l{asking_listener(fv::ClientAuth::Required, other_authority.cert_pem, 0,
                                       TLS1_2_VERSION)};
        REQUIRE(l.ok());
        const auto tr = timed_send(t, identity_request(l, settings, identity), deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::NotSent, R::PreWriteError);
        expect_no_request_byte(l, 1);
        const auto cs = l.connections();
        REQUIRE(cs.size() == 1);
        CHECK_FALSE(cs[0].tls_handshake_done);
        CHECK(cs[0].server_alert != -1); // the vendor refused us at the TLS level
    }
    SECTION("TLS 1.3: the refusal comes after the handshake, when the request may be written") {
        fv::Listener ok{asking_listener(fv::ClientAuth::Required, fx.pki.root.cert_pem,
                                        TLS1_3_VERSION, TLS1_3_VERSION)};
        REQUIRE(ok.ok());
        const auto control =
            timed_send(t, identity_request(ok, settings, identity), deadline_in(3s));
        YUZU_CHECK_SEND(control.r, O::Definite, R::Complete);

        fv::Listener l{asking_listener(fv::ClientAuth::Required, other_authority.cert_pem,
                                       TLS1_3_VERSION, TLS1_3_VERSION)};
        REQUIRE(l.ok());
        const auto tr = timed_send(t, identity_request(l, settings, identity), deadline_in(3s));
        // Our side of a 1.3 handshake ends before the vendor judges our certificate, so the
        // request head is written whatever the vendor then does: never "not sent". The reason is
        // whatever the library reports for the closed connection.
        CHECK(tr.r.core.outcome == O::Ambiguous);
        CHECK(tr.r.core.reason != R::PreWriteError);
        // The vendor's application never got a byte: it refused at the TLS level.
        const auto cs = settled(l, 1);
        INFO(describe(cs));
        REQUIRE(cs.size() == 1);
        CHECK_FALSE(cs[0].tls_handshake_done);
        CHECK(cs[0].app_bytes_received == 0);
        CHECK_FALSE(cs[0].head_complete);
        CHECK(cs[0].server_alert != -1);
    }
}

TEST_CASE("outbound_transport: our certificate beside a bundle, a pin and a floor (client "
          "certificate)",
          "[outbound_transport][outbound_client_certificate]") {
    const auto& vendor = fv::shared_test_pki();
    const ClientFixture fx;
    auto settings = fx.settings();
    settings.ca_pem = canonical_ca(vendor.ca_pem);
    settings.spki_pins = {spki_pin_of(vendor.leaf_cert_pem)};
    settings.min_version = ob::TlsFloor::Tls13;
    auto t = make_transport(bare_config());

    SECTION("all of them hold: the vendor is accepted and sees both certificates") {
        fv::Listener l{asking_listener(fv::ClientAuth::Required, fx.pki.root.cert_pem)};
        REQUIRE(l.ok());
        const auto tr =
            timed_send(t, identity_request(l, settings, fx.identity(settings)), deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
        const auto cs = settled(l, 1);
        REQUIRE(cs.size() == 1);
        CHECK(cs[0].tls_version == "TLSv1.3");
        CHECK(cs[0].head_complete);
        REQUIRE(cs[0].client_chain_sha256.size() == 2);
        CHECK(cs[0].client_chain_sha256[0] == fx.pki.leaf_sha256);
    }
    SECTION("a pin that matches nothing still refuses the vendor, before any request byte") {
        settings.spki_pins = {other_pin()};
        fv::Listener l{asking_listener(fv::ClientAuth::Required, fx.pki.root.cert_pem)};
        REQUIRE(l.ok());
        const auto tr =
            timed_send(t, identity_request(l, settings, fx.identity(settings)), deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::NotSent, R::PreWriteError);
        expect_no_request_byte(l, 1);
    }
    SECTION("another authority's bundle still refuses the vendor") {
        settings.ca_pem = canonical_ca(vendor.untrusted_ca_pem);
        fv::Listener l{asking_listener(fv::ClientAuth::Required, fx.pki.root.cert_pem)};
        REQUIRE(l.ok());
        const auto tr =
            timed_send(t, identity_request(l, settings, fx.identity(settings)), deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::NotSent, R::PreWriteError);
        expect_no_request_byte(l, 1);
    }
    SECTION("a floor of 1.3 still refuses a vendor that stops at 1.2") {
        fv::Listener l{asking_listener(fv::ClientAuth::Required, fx.pki.root.cert_pem, 0,
                                       TLS1_2_VERSION)};
        REQUIRE(l.ok());
        const auto tr =
            timed_send(t, identity_request(l, settings, fx.identity(settings)), deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::NotSent, R::PreWriteError);
        expect_no_request_byte(l, 1);
    }
}

TEST_CASE("outbound_transport: a connection with no certificate shows none to a vendor that asks "
          "for one optionally (client certificate)",
          "[outbound_transport][outbound_client_certificate]") {
    const ClientFixture fx;
    fv::Listener l{asking_listener(fv::ClientAuth::Optional, fx.pki.root.cert_pem)};
    REQUIRE(l.ok());
    auto t = make_transport(test_config());
    const auto none = timed_send(t, tls_request(l, std::nullopt), deadline_in(3s));
    const auto bare = timed_send(t, tls_request(l, tls_settings("", {})), deadline_in(3s));
    // Control: the vendor does see a certificate when the connection has one.
    const auto settings = fx.settings();
    const auto with =
        timed_send(t, identity_request(l, settings, fx.identity(settings)), deadline_in(3s));
    YUZU_CHECK_SEND(none.r, O::Definite, R::Complete);
    YUZU_CHECK_SEND(bare.r, O::Definite, R::Complete);
    YUZU_CHECK_SEND(with.r, O::Definite, R::Complete);
    const auto cs = settled(l, 3);
    INFO(describe(cs));
    REQUIRE(cs.size() == 3);
    for (std::size_t i = 0; i < 2; ++i) {
        CHECK(cs[i].tls_handshake_done);
        CHECK(cs[i].head_complete);
        CHECK(cs[i].client_chain_sha256.empty());
    }
    REQUIRE(cs[2].client_chain_sha256.size() == 2);
    CHECK(cs[2].client_chain_sha256[0] == fx.pki.leaf_sha256);
}

TEST_CASE("outbound_transport: a request whose identity cannot be put on the connection is not "
          "sent (client certificate)",
          "[outbound_transport][outbound_client_certificate]") {
    const ClientFixture fx;
    // An identity that holds nothing cannot be applied. A load never returns one (it tries the pair
    // on a scratch context first), so this is the only way to reach the refusal in the transport.
    const auto settings = fx.settings();
    const auto nothing = ob::ClientIdentityTestAccess::nothing();
    // The vendor asks only optionally, so a send with no certificate would be served: it is the
    // transport that must refuse.
    fv::Listener l{asking_listener(fv::ClientAuth::Optional, fx.pki.root.cert_pem)};
    REQUIRE(l.ok());
    auto t = make_transport(test_config());

    const auto control =
        timed_send(t, identity_request(l, settings, fx.identity(settings)), deadline_in(3s));
    YUZU_CHECK_SEND(control.r, O::Definite, R::Complete);

    ob::SendResult r;
    std::string log;
    {
        yuzu::test::LogCapture logs;
        r = t.send(identity_request(l, settings, nothing), deadline_in(3s));
        logs.stop();
        log = logs.text();
    }
    YUZU_CHECK_SEND(r, O::NotSent, R::LocalResourceUnavailable);
    CHECK(r.attempts == 1);
    CHECK(count_of(log, "the TLS trust settings could not be applied") == 1);
    CHECK(log.find("PRIVATE KEY") == std::string::npos);
    CHECK(log.find(fx.keys.path().string()) == std::string::npos);
    // Only the control reached the vendor: the refused send made no connection at all.
    std::this_thread::sleep_for(kQuiet);
    CHECK(l.accepted() == 1);
}

TEST_CASE("outbound_transport: a vendor that asks for a certificate but takes only RSA or ECDSA "
          "signatures is served without ours when our key is Ed25519 (client certificate)",
          "[outbound_transport][outbound_client_certificate]") {
    // The certificate and key are on the connection either way; the vendor sees the certificate
    // only when it asks and accepts the key's signature type. Here it asks and does not accept it:
    // the TLS library sends an empty certificate, the handshake completes and the request goes.
    const auto ed = oc::make_pki(oc::KeyKind::Ed25519);
    const auto ec = oc::make_pki(oc::KeyKind::Ec256);
    ClientKeyFolder keys;
    keys.put("client-ed", oc::key_pem(ed.leaf_key.get()));
    keys.put("client-ec", oc::key_pem(ec.leaf_key.get()));
    const auto settings_of = [](const oc::Pki& pki, std::string key) {
        auto chain = ob::canonical_client_chain(pki.chain());
        REQUIRE(chain.has_value());
        ob::TlsSettings s;
        s.client_cert_pem = std::move(*chain);
        s.client_key = std::move(key);
        return s;
    };
    const auto ed_settings = settings_of(ed, "client-ed");
    const auto ec_settings = settings_of(ec, "client-ec");

    struct Version {
        int min;
        int max;
        const char* name;
    };
    const Version versions[] = {{0, TLS1_2_VERSION, "TLSv1.2"},
                                {TLS1_3_VERSION, TLS1_3_VERSION, "TLSv1.3"}};
    for (const auto& v : versions) {
        INFO(v.name);
        // Only the control's root: the two roots share one name, and the vendor would pick the first.
        auto options = asking_listener(fv::ClientAuth::Optional, ec.root.pem, v.min, v.max);
        options.client_sigalgs = "ECDSA+SHA256:RSA+SHA256";
        fv::Listener l{options};
        REQUIRE(l.ok());
        auto t = make_transport(test_config());

        const auto not_shown = timed_send(
            t, identity_request(l, ed_settings, keys.load(ed_settings)), deadline_in(3s));
        // Control: a key the vendor does accept is shown, to the same listener.
        const auto shown = timed_send(
            t, identity_request(l, ec_settings, keys.load(ec_settings)), deadline_in(3s));
        YUZU_CHECK_SEND(not_shown.r, O::Definite, R::Complete);
        YUZU_CHECK_SEND(shown.r, O::Definite, R::Complete);
        const auto cs = settled(l, 2);
        INFO(describe(cs));
        REQUIRE(cs.size() == 2);
        CHECK(cs[0].tls_version == v.name);
        CHECK(cs[0].client_cert_requested);
        CHECK(cs[0].head_complete);
        CHECK(cs[0].client_chain_sha256.empty());
        CHECK(cs[1].client_cert_requested);
        CHECK(cs[1].head_complete);
        CHECK(cs[1].client_chain_sha256.size() == 2);
    }
}

TEST_CASE("outbound_transport: a vendor that does not ask for a certificate is served and sees none "
          "(client certificate)",
          "[outbound_transport][outbound_client_certificate]") {
    const ClientFixture fx;
    fv::Listener l{tls_listener()};
    REQUIRE(l.ok());
    auto t = make_transport(test_config());
    const auto settings = fx.settings();

    const auto tr = timed_send(t, identity_request(l, settings, fx.identity(settings)), deadline_in(3s));
    YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
    const auto cs = settled(l, 1);
    INFO(describe(cs));
    REQUIRE(cs.size() == 1);
    CHECK(cs[0].tls_handshake_done);
    CHECK(cs[0].head_complete);
    CHECK_FALSE(cs[0].client_cert_requested);
    CHECK(cs[0].client_chain_sha256.empty());
}

// ── Address rules: this server's own addresses and declared NAT64 prefixes ────

namespace {

using yuzu::server::AddressRules;
using yuzu::server::net::IpAddr;

/// Rules whose own-address reader answers `own` (nullopt = the set could not be determined) and
/// counts its calls.
std::shared_ptr<const AddressRules>
own_rules(std::optional<std::vector<std::string>> own, std::shared_ptr<std::atomic<int>> reads,
          std::vector<yuzu::server::oidc::egress::Nat64Prefix> prefixes = {}) {
    AddressRules r;
    r.nat64_prefixes = std::move(prefixes);
    r.own_addresses = [own = std::move(own), reads]() -> std::optional<std::set<IpAddr>> {
        reads->fetch_add(1);
        if (!own)
            return std::nullopt;
        std::set<IpAddr> out;
        for (const auto& text : *own)
            out.insert(*yuzu::server::net::parse_ip_addr(text));
        return out;
    };
    return std::make_shared<const AddressRules>(std::move(r));
}

ob::TransportConfig with_rules(const HookCounter& hooks,
                               std::shared_ptr<const AddressRules> rules) {
    auto c = hooks.config();
    c.address_rules = std::move(rules);
    return c;
}

} // namespace

TEST_CASE("outbound_transport: an own address is NotSent DestinationRefused and is read again on "
          "each send",
          "[outbound_transport][outbound_address_rules]") {
    fv::Listener l;
    REQUIRE(l.ok());
    const auto reads = std::make_shared<std::atomic<int>>(0);
    HookCounter hooks;
    ob::HttplibOutboundTransport t(with_rules(hooks, own_rules({{"127.0.0.1"}}, reads)),
                                   fixed_lookup({"127.0.0.1"}),
                                   std::make_shared<net::ResolverPool>());
    // A literal, then a name that resolves to it, then the IPv4-mapped spelling of it.
    const std::string port = std::to_string(l.port());
    int expected_reads = 0;
    for (const auto& url : {l.url(), l.host_url(), "http://[::ffff:7f00:1]:" + port + "/"}) {
        CAPTURE(url);
        const auto tr = timed_send(t, post(url, "{}"), deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::NotSent, R::DestinationRefused);
        CHECK(tr.r.attempts == 0);
        CHECK(reads->load() == ++expected_reads);
    }
    CHECK(hooks.calls->load() == 0); // no client object existed
    std::this_thread::sleep_for(kQuiet);
    CHECK(l.accepted() == 0);
}

TEST_CASE("outbound_transport: an address that is not the server's own is sent to",
          "[outbound_transport][outbound_address_rules]") {
    fv::Listener l;
    REQUIRE(l.ok());
    const auto reads = std::make_shared<std::atomic<int>>(0);
    auto cfg = test_config();
    cfg.address_rules = own_rules({{"192.0.2.10", "2001:db8::10"}}, reads);
    ob::HttplibOutboundTransport t(cfg, fixed_lookup({"127.0.0.1"}),
                                   std::make_shared<net::ResolverPool>());
    const auto tr = timed_send(t, request(l.url()), deadline_in(3s));
    YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
    CHECK(reads->load() == 1);
}

TEST_CASE("outbound_transport: a declared prefix refuses a metadata address and finds an own one",
          "[outbound_transport][outbound_address_rules]") {
    fv::Listener l;
    REQUIRE(l.ok());
    const auto prefix = yuzu::server::oidc::egress::parse_nat64_prefix("2001:db8:64::/96");
    REQUIRE(prefix.has_value());
    const auto reads = std::make_shared<std::atomic<int>>(0);
    HookCounter hooks;
    // 169.254.169.254 and 127.0.0.1 under the declared prefix; the second is the server's own.
    ob::HttplibOutboundTransport t(with_rules(hooks, own_rules({{"127.0.0.1"}}, reads, {*prefix})));
    for (const char* host : {"2001:db8:64::a9fe:a9fe", "2001:db8:64::7f00:1"}) {
        CAPTURE(host);
        const auto tr = timed_send(
            t, post(std::string("http://[") + host + "]:" + std::to_string(l.port()) + "/", "{}"),
            deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::NotSent, R::DestinationRefused);
        CHECK(tr.r.attempts == 0);
    }
    CHECK(reads->load() == 1); // the metadata address is refused before the set is read
    CHECK(hooks.calls->load() == 0);
    std::this_thread::sleep_for(kQuiet);
    CHECK(l.accepted() == 0);
}

TEST_CASE("outbound_transport: an unreadable or missing own-address set is NotSent "
          "DestinationResolverBusy",
          "[outbound_transport][outbound_address_rules]") {
    fv::Listener l;
    REQUIRE(l.ok());
    const auto reads = std::make_shared<std::atomic<int>>(0);
    struct Case {
        const char* what;
        std::shared_ptr<const AddressRules> rules;
        int want_reads;
    };
    std::vector<Case> cases;
    cases.push_back({"the set could not be determined", own_rules(std::nullopt, reads), 1});
    cases.push_back({"no reader", std::make_shared<const AddressRules>(), 0});
    for (const auto& c : cases) {
        CAPTURE(c.what);
        reads->store(0);
        HookCounter hooks;
        ob::HttplibOutboundTransport t(with_rules(hooks, c.rules), fixed_lookup({"127.0.0.1"}),
                                       std::make_shared<net::ResolverPool>());
        for (const auto& url : {l.url(), l.host_url()}) {
            const auto tr = timed_send(t, post(url, "{}"), deadline_in(3s));
            YUZU_CHECK_SEND(tr.r, O::NotSent, R::DestinationResolverBusy);
            CHECK(tr.r.attempts == 0);
        }
        CHECK(reads->load() == 2 * c.want_reads);
        CHECK(hooks.calls->load() == 0);
    }
    std::this_thread::sleep_for(kQuiet);
    CHECK(l.accepted() == 0);
}

TEST_CASE("outbound_transport: a refused destination is refused with a client certificate too, and "
          "the certificate is never shown",
          "[outbound_transport][outbound_address_rules][outbound_client_certificate]") {
    const ClientFixture fx;
    fv::Listener l{asking_listener(fv::ClientAuth::Required, fx.pki.root.cert_pem)};
    REQUIRE(l.ok());
    const auto settings = fx.settings();
    const auto identity = fx.identity(settings);
    REQUIRE(identity);
    const auto reads = std::make_shared<std::atomic<int>>(0);
    struct Case {
        const char* what;
        std::shared_ptr<const AddressRules> rules;
        R want;
    };
    const std::vector<Case> cases{
        {"an own address", own_rules({{"127.0.0.1"}}, reads), R::DestinationRefused},
        {"the set could not be determined", own_rules(std::nullopt, reads),
         R::DestinationResolverBusy},
    };
    for (const auto& c : cases) {
        CAPTURE(c.what);
        reads->store(0);
        HookCounter hooks;
        ob::HttplibOutboundTransport t(with_rules(hooks, c.rules), fixed_lookup({"127.0.0.1"}),
                                       std::make_shared<net::ResolverPool>());
        const auto tr = timed_send(t, identity_request(l, settings, identity), deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::NotSent, c.want);
        CHECK(tr.r.attempts == 0);
        CHECK(reads->load() == 1);
        CHECK(hooks.calls->load() == 0); // no client object existed
    }
    std::this_thread::sleep_for(kQuiet);
    CHECK(l.accepted() == 0);
}

TEST_CASE("outbound_transport: the warning for an unreadable own-address set names the cause, "
          "the host and no address, once per host",
          "[outbound_transport][outbound_address_rules]") {
    const auto reads = std::make_shared<std::atomic<int>>(0);
    HookCounter hooks;
    ob::HttplibOutboundTransport t(with_rules(hooks, own_rules(std::nullopt, reads)),
                                   fixed_lookup({"198.51.100.7"}),
                                   std::make_shared<net::ResolverPool>());
    // The throttle is per process: each host name here is used by this case only.
    yuzu::test::LogCapture log;
    for (const char* url :
         {"http://own-unknown-a.example.test/x?y=1", "http://own-unknown-a.example.test/x?y=2",
          "http://own-unknown-b.example.test/x?y=1"}) {
        const auto tr = timed_send(t, post(url, "{}"), deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::NotSent, R::DestinationResolverBusy);
    }
    log.stop();
    const std::string text = log.text();
    CHECK(count_of(text, "this server's network interfaces could not be read") == 2);
    // Each send also logs its own result line, which names the host: count the warning only.
    for (const char* host : {"own-unknown-a.example.test", "own-unknown-b.example.test"}) {
        CAPTURE(host);
        CHECK(count_of(text, std::string("send to http://") + host +
                                 ": this server's network interfaces could not be read") == 1);
    }
    CHECK(text.find("198.51.100.7") == std::string::npos);
    CHECK(text.find("/x?y=") == std::string::npos);
}

TEST_CASE("outbound_transport: the warning for a refused destination names the host and the "
          "class, never an address, once per host",
          "[outbound_transport][outbound_address_rules]") {
    const auto reads = std::make_shared<std::atomic<int>>(0);
    HookCounter hooks;
    struct Case {
        const char* host;
        const char* address; // what the host resolves to; 192.0.2.10 is the server's own
        const char* refused_class;
    };
    // The throttle is per process: each host name here is used by this case only.
    const std::vector<Case> cases = {
        {"refused-own-a.example.test", "192.0.2.10", "own-address"},
        {"refused-own-b.example.test", "192.0.2.10", "own-address"},
        {"refused-link-local.example.test", "169.254.169.254", "link-local"},
        {"refused-metadata.example.test", "100.100.100.200", "cloud-metadata"},
    };
    yuzu::test::LogCapture log;
    for (const auto& c : cases) {
        CAPTURE(c.host);
        ob::HttplibOutboundTransport t(with_rules(hooks, own_rules({{"192.0.2.10"}}, reads)),
                                       fixed_lookup({c.address}),
                                       std::make_shared<net::ResolverPool>());
        for (const char* path : {"/x?y=1", "/x?y=2"}) {
            const auto tr =
                timed_send(t, post(std::string("http://") + c.host + path, "{}"), deadline_in(3s));
            YUZU_CHECK_SEND(tr.r, O::NotSent, R::DestinationRefused);
        }
    }
    log.stop();
    const std::string text = log.text();
    CHECK(count_of(text, ": destination refused (") == cases.size());
    for (const auto& c : cases) {
        CAPTURE(c.host);
        // Each send also logs its own result line, which names the host: count the warning only.
        CHECK(count_of(text, std::string("send to http://") + c.host + ": destination refused (" +
                                 c.refused_class + "); nothing was sent") == 1);
        CHECK(text.find(c.address) == std::string::npos);
    }
    CHECK(text.find("/x?y=") == std::string::npos);
}

TEST_CASE("outbound_transport: no rules leaves the destination answers alone",
          "[outbound_transport][outbound_address_rules]") {
    fv::Listener l;
    REQUIRE(l.ok());
    ob::TransportConfig cfg = test_config();
    REQUIRE(cfg.address_rules == nullptr);
    ob::HttplibOutboundTransport t(cfg, fixed_lookup({"127.0.0.1"}),
                                   std::make_shared<net::ResolverPool>());
    const auto sent = timed_send(t, request(l.url()), deadline_in(3s));
    YUZU_CHECK_SEND(sent.r, O::Definite, R::Complete);
    const auto refused = timed_send(t, request("http://169.254.169.254/"), deadline_in(3s));
    YUZU_CHECK_SEND(refused.r, O::NotSent, R::DestinationRefused);
}

#endif // !YUZU_TSAN_BUILD
