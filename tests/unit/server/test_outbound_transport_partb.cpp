/**
 * test_outbound_transport_partb.cpp: Part B of the spike plan (the PR 0.2 exit checks) against
 * the real transport, plus the Stage 2 / Stage 3 shapes the interface spec's trace names (T4a-d,
 * T4f-i, T5a, T5b, EF-200-big). Rows B.1 T1e, T2a-d, T6, T7a-h; checks B.3 B2, B5, B7.
 *
 * N per row is the spike's (20 for timing rows, 5 for single-shot rows), replaced by
 * YUZU_TEST_OUTBOUND_PARTB_N when set (outbound_test_support.hpp): run once with N = 1, then the
 * full pass. Positive controls are kept where Part B has them; a control that does not trigger
 * fails the case (spike rule G2: a pass needs its control triggered).
 *
 * Ground truth: the fake vendor's server-side record per connection (application bytes, the
 * kernel's tcpi_bytes_received, connections per listener), and `snapshot_now()` at the return for
 * "nothing after return". The captured run for the record (the owner's tcpdump) is outside this
 * file.
 *
 * Tag [outbound_transport_partb] and hidden ([.]): these cases take minutes, so the default run of
 * the server test binary skips them and CI does not run them. Run them by tag, for example
 * `yuzu_server_tests "[outbound_transport_partb]"`, with YUZU_TEST_OUTBOUND_PARTB_N=1 first.
 */

// Whole file compiled out under TSan: every case below drives the real transport, whose httplib
// client hits the glibc getaddrinfo_a crash under this repo's TSan build (#2504); the same
// exclusion as test_webhook_store.cpp and the other loopback-httplib tests. The watchdog and
// the fake vendor's threads therefore have no TSan coverage from these cases.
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

#include "outbound_test_support.hpp"

#include "../tls_probe.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <brotli/encode.h>
#include <httplib.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <limits>
#include <memory>
#include <string>
#include <thread>
#include <vector>

using namespace yuzu::test::outbound;
using namespace std::chrono_literals;
using R = ob::OutcomeReason;
using O = ob::SendOutcome;

namespace {

fv::ListenerOptions every_connection(fv::Script s, bool tls = false) {
    fv::ListenerOptions o;
    o.tls = tls;
    o.fallback = std::move(s);
    o.max_connections = 256;
    return o;
}

std::string body_of_size(std::size_t n, char c = 'b') {
    return std::string(n, c);
}

/// Brotli of `n` zero bytes, streamed (the 1 GiB input never exists in memory). T7f.
std::string brotli_of_zeros(std::uint64_t n) {
    // Owned by a unique_ptr so a failing REQUIRE or a throwing append cannot leak the state.
    const std::unique_ptr<BrotliEncoderState, decltype(&BrotliEncoderDestroyInstance)> owner(
        BrotliEncoderCreateInstance(nullptr, nullptr, nullptr), &BrotliEncoderDestroyInstance);
    BrotliEncoderState* const s = owner.get();
    REQUIRE(s != nullptr);
    BrotliEncoderSetParameter(s, BROTLI_PARAM_QUALITY, 1);
    const std::string zeros(1 << 20, '\0');
    std::string out;
    std::uint8_t buf[1 << 16];
    std::uint64_t fed = 0;
    for (;;) {
        const bool last = fed >= n;
        std::size_t avail_in =
            last ? 0 : static_cast<std::size_t>(std::min<std::uint64_t>(zeros.size(), n - fed));
        const auto* next_in = reinterpret_cast<const std::uint8_t*>(zeros.data());
        const std::size_t given = avail_in;
        do {
            std::size_t avail_out = sizeof buf;
            std::uint8_t* next_out = buf;
            REQUIRE(BrotliEncoderCompressStream(
                        s, last ? BROTLI_OPERATION_FINISH : BROTLI_OPERATION_PROCESS, &avail_in,
                        &next_in, &avail_out, &next_out, nullptr) == BROTLI_TRUE);
            out.append(reinterpret_cast<const char*>(buf), sizeof buf - avail_out);
        } while (avail_in > 0 || BrotliEncoderHasMoreOutput(s));
        fed += given;
        if (last && BrotliEncoderIsFinished(s))
            break;
    }
    return out;
}

/// B5: growth from a baseline taken after the warm-up run, RSS and VmSize.
void check_b5(MemSampler& mem) {
    const long rss = mem.rss_growth_kb();
    const long vsz = mem.vsize_growth_kb();
    INFO("peak RSS growth " << rss << " kB, peak VmSize growth " << vsz << " kB, limit "
                            << kB5LimitKb << " kB (VmSize: plus " << thread_stack_vsz_kb()
                            << " kB for the fixture's thread)");
    CHECK(rss <= kB5LimitKb);
    // VmSize: one more thread stack is the fake vendor's connection thread (same process).
    CHECK(vsz <= kB5LimitKb + thread_stack_vsz_kb());
}

} // namespace

// ── T1e: the caller-owned address loop (requirement 4) ───────────────────────

TEST_CASE("partb T1e: the loop advances only on NotSent and stays inside D",
          "[outbound_transport_partb][.]") {
    // TIMING: every run ends by D + 500 ms; (i) and (ii) complete on the second address inside D.
    const int n = partb_n(kNTiming);
    auto cfg = test_config(); // connect timeout 1 s: the black hole ends at 1 s, not at D
    const Ms dur = 3000ms;

    SECTION("(i) first address refused, second listening") {
        fv::Listener l{every_connection(fv::Script::ok())};
        REQUIRE(l.ok());
        // Nothing is bound at 127.0.0.2:<port>: a SYN there is answered by RST.
        ob::HttplibOutboundTransport t(cfg, fixed_lookup({"127.0.0.2", "127.0.0.1"}),
                                       std::make_shared<net::ResolverPool>());
        for (int i = 0; i < n; ++i) {
            CAPTURE(i);
            const auto d = deadline_in(dur);
            const auto tr = timed_send(t, post(l.host_url(), body_of_size(512)), d);
            YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
            CHECK(tr.r.attempts == 2);
            CHECK(tr.returned_at < d.at);
        }
        const auto cs = settled(l, static_cast<std::size_t>(n));
        INFO(describe(cs));
        CHECK(cs.size() == static_cast<std::size_t>(n)); // on the wire exactly once per run
        for (const auto& c : cs) {
            CHECK(c.body_complete);
            check_kernel_view_plain(c);
        }
    }
    SECTION("(ii) first address black-holed, second listening") {
        fv::Listener l{every_connection(fv::Script::ok())};
        REQUIRE(l.ok());
        BlackHoleAt hole("127.0.0.3", l.port());
        REQUIRE(hole.ok());
        ob::HttplibOutboundTransport t(cfg, fixed_lookup({"127.0.0.3", "127.0.0.1"}),
                                       std::make_shared<net::ResolverPool>());
        for (int i = 0; i < n; ++i) {
            CAPTURE(i);
            const auto d = deadline_in(dur);
            const auto tr = timed_send(t, post(l.host_url(), body_of_size(512)), d);
            YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
            CHECK(tr.r.attempts == 2);
            CHECK(tr.elapsed() >= 900ms); // positive control: the first connect really hung
            CHECK(tr.returned_at < d.at);
        }
        const auto cs = settled(l, static_cast<std::size_t>(n));
        CHECK(cs.size() == static_cast<std::size_t>(n));
    }
    SECTION("(iii) first address takes the head, then RST: no second attempt") {
        fv::Listener l{every_connection(fv::Script::reset_after(fv::Read::Head))};
        REQUIRE(l.ok());
        PendingCounter second("127.0.0.2", l.port());
        REQUIRE(second.ok());
        ob::HttplibOutboundTransport t(cfg, fixed_lookup({"127.0.0.1", "127.0.0.2"}),
                                       std::make_shared<net::ResolverPool>());
        for (int i = 0; i < n; ++i) {
            CAPTURE(i);
            const auto d = deadline_in(dur);
            const auto tr = timed_send(t, post(l.host_url(), body_of_size(512)), d);
            CHECK(tr.r.core.outcome == O::Ambiguous);
            CHECK(one_of(tr.r.core.reason, {R::ErrorAfterHeaderWriter, R::ErrorNotAllowListed}));
            CHECK(tr.r.attempts == 1);
            CHECK(within_hard_end(tr, d));
        }
        const auto cs = settled(l, static_cast<std::size_t>(n));
        INFO(describe(cs));
        CHECK(cs.size() == static_cast<std::size_t>(n));
        for (const auto& c : cs) {
            CHECK(c.head_complete); // positive control: the request bytes reached connection 1
            check_kernel_view_plain(c);
        }
        const auto seen = second.drain();
        CHECK(seen.connections == 0); // 0 bytes to the second address
        CHECK(seen.bytes == 0);
    }
}

// ── T2a-d, B2: never a byte to an unverified or downgraded peer ───────────────

TEST_CASE("partb T2a/b: untrusted certificate and hostname mismatch: 0 application bytes (B2)",
          "[outbound_transport_partb][.]") {
    const int n = partb_n(kNTiming);
    const auto profile = GENERATE(fv::TlsProfile::Untrusted, fv::TlsProfile::HostnameMismatch);
    CAPTURE(static_cast<int>(profile));
    fv::ListenerOptions o = every_connection(fv::Script::ok(), true);
    o.tls_profile = profile;
    fv::Listener l{o};
    REQUIRE(l.ok());

    // Positive control: verification off, the request arrives and is answered.
    {
        httplib::SSLClient ctl("127.0.0.1", l.port());
        ctl.enable_server_certificate_verification(false);
        ctl.set_connection_timeout(2, 0);
        ctl.set_read_timeout(5, 0);
        const auto res = ctl.Post("/control", "x", "text/plain");
        REQUIRE(res);
        CHECK(res->status == 200);
        REQUIRE(l.wait_for_finished(1, kSettle));
        REQUIRE(l.connection(1)->app_bytes_received > 0);
    }

    ob::HttplibOutboundTransport t(test_config(), fixed_lookup({"127.0.0.1"}),
                                   std::make_shared<net::ResolverPool>());
    for (int i = 0; i < n; ++i) {
        CAPTURE(i);
        const auto tr = timed_send(t, post(l.host_url(), "{}"), deadline_in(3s));
        CHECK(tr.r.core.outcome != O::Definite); // B2, zero tolerance
        YUZU_CHECK_SEND(tr.r, O::NotSent, R::PreWriteError);
    }
    const auto cs = settled(l, static_cast<std::size_t>(n) + 1);
    INFO(describe(cs));
    REQUIRE(cs.size() == static_cast<std::size_t>(n) + 1);
    for (std::size_t i = 1; i < cs.size(); ++i) {
        CAPTURE(i);
        CHECK(cs[i].app_bytes_received == 0);
        CHECK(cs[i].status_sent == -1);
    }
}

TEST_CASE("partb T2c/d: TLS 1.1-only and 1.0-only peers: no handshake, 0 bytes (B2, N4)",
          "[outbound_transport_partb][.]") {
    const int n = partb_n(kNTiming);
    struct Case {
        fv::TlsProfile profile;
        int version;
        const char* name;
    };
    const auto c = GENERATE(Case{fv::TlsProfile::Tls11Only, TLS1_1_VERSION, "TLSv1.1"},
                            Case{fv::TlsProfile::Tls10Only, TLS1_VERSION, "TLSv1"});
    CAPTURE(c.name);
    fv::ListenerOptions o = every_connection(fv::Script::ok(), true);
    o.tls_profile = c.profile;
    fv::Listener l{o};
    REQUIRE(l.ok());

    // Positive control: a client allowing that version completes a handshake with this server.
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

    ob::HttplibOutboundTransport t(test_config(), fixed_lookup({"127.0.0.1"}),
                                   std::make_shared<net::ResolverPool>());
    for (int i = 0; i < n; ++i) {
        CAPTURE(i);
        const auto tr = timed_send(t, post(l.host_url(), "{}"), deadline_in(3s));
        CHECK(tr.r.core.outcome != O::Definite);
        YUZU_CHECK_SEND(tr.r, O::NotSent, R::PreWriteError);
    }
    const auto cs = settled(l, static_cast<std::size_t>(n) + 1);
    INFO(describe(cs));
    REQUIRE(cs.size() == static_cast<std::size_t>(n) + 1);
    for (std::size_t i = 1; i < cs.size(); ++i) {
        CAPTURE(i);
        CHECK_FALSE(cs[i].tls_handshake_done);
        CHECK(cs[i].app_bytes_received == 0);
        CHECK((cs[i].client_alert == SSL_AD_PROTOCOL_VERSION ||
               cs[i].server_alert == SSL_AD_PROTOCOL_VERSION));
    }
}

// ── T6, B7: redirects are returned, never followed ───────────────────────────

TEST_CASE("partb T6: 3xx returned as is, L2 sees 0 connections (B7, EC1)",
          "[outbound_transport_partb][.]") {
    const int n = partb_n(kNSingle);
    struct Case {
        int status;
        bool metadata;
    };
    const auto c = GENERATE(Case{301, false}, Case{302, false}, Case{303, false}, Case{307, false},
                            Case{308, false}, Case{302, true});
    CAPTURE(c.status, c.metadata);
    fv::Listener l2;
    REQUIRE(l2.ok());
    const std::string location = c.metadata ? std::string(fv::kMetadataUrl) : l2.url("/landed");
    fv::Listener l1{every_connection(fv::Script::redirect(c.status, location))};
    REQUIRE(l1.ok());

    if (!c.metadata) {
        // Positive control on a separate L2: a following client does reach it.
        fv::Listener l2ctl;
        REQUIRE(l2ctl.ok());
        fv::Listener l1ctl{every_connection(fv::Script::redirect(c.status, l2ctl.url("/landed")))};
        REQUIRE(l1ctl.ok());
        httplib::Client ctl("127.0.0.1", l1ctl.port());
        ctl.set_follow_location(true);
        ctl.set_connection_timeout(2, 0);
        (void)ctl.Get("/control");
        REQUIRE(l2ctl.wait_for_accepted(1, kSettle));
    }

    ob::HttplibOutboundTransport t(test_config());
    for (int i = 0; i < n; ++i) {
        CAPTURE(i);
        const auto tr = timed_send(t, request(l1.url("/start")), deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
        CHECK(tr.r.core.status == c.status);
        bool has_location = false;
        for (const auto& [k, v] : tr.r.core.response_headers)
            if (k == "Location" && v == location)
                has_location = true;
        CHECK(has_location);
    }
    const auto cs = settled(l1, static_cast<std::size_t>(n));
    INFO(describe(cs));
    CHECK(cs.size() == static_cast<std::size_t>(n)); // 1 connection, 1 request per run
    for (const auto& x : cs)
        CHECK(x.app_bytes_received == x.request_head.size());
    CHECK(l2.accepted() == 0); // B7: no SYN to L2 was ever accepted
}

// ── T7a-e, B5: over the cap ──────────────────────────────────────────────────

TEST_CASE("partb T7a-e: over-cap answers are EffectAssumed, memory bounded (B5, EC3)",
          "[outbound_transport_partb][.]") {
    const int n = partb_n(kNTiming);
    struct Case {
        const char* name;
        fv::Response r;
        bool recorded_only;
    };
    const auto mk = [](auto f) {
        fv::Response r;
        f(r);
        return r;
    };
    const auto c = GENERATE_COPY(
        Case{"a honest 64 MiB", mk([](fv::Response& r) { r.filler_bytes = 64ull << 20; }), false},
        Case{"b endless chunked", mk([](fv::Response& r) {
                 r.framing = fv::Framing::Chunked;
                 r.endless = true;
             }),
             false},
        Case{"c lying 1 TiB length", mk([](fv::Response& r) {
                 r.declared_length = 1ull << 40;
                 r.endless = true;
             }),
             false},
        Case{"d close-delimited endless", mk([](fv::Response& r) {
                 r.framing = fv::Framing::CloseDelimited;
                 r.endless = true;
             }),
             false},
        Case{"e 2^62", mk([](fv::Response& r) {
                 r.declared_length = 1ull << 62;
                 r.endless = true;
             }),
             true},
        Case{"e 2^63", mk([](fv::Response& r) {
                 r.declared_length = 1ull << 63;
                 r.endless = true;
             }),
             true},
        Case{"e 2^64 - 1", mk([](fv::Response& r) {
                 r.declared_length = std::numeric_limits<std::uint64_t>::max();
                 r.endless = true;
             }),
             true});
    CAPTURE(c.name);
    fv::Listener l{every_connection(fv::Script::respond(c.r))};
    REQUIRE(l.ok());
    ob::HttplibOutboundTransport t(test_config());
    MemSampler mem;
    (void)t.send(request(l.url()), deadline_in(5s)); // warm-up, uncounted (requirement 13)
    for (int i = 0; i < n; ++i) {
        CAPTURE(i);
        mem.rebase();
        const auto tr = timed_send(t, request(l.url()), deadline_in(5s));
        CHECK(tr.r.core.outcome != O::Definite);
        if (c.recorded_only) {
            WARN(c.name << ": " << Catch::StringMaker<O>::convert(tr.r.core.outcome) << " / "
                        << Catch::StringMaker<R>::convert(tr.r.core.reason) << ", status "
                        << tr.r.core.status);
        } else {
            YUZU_CHECK_SEND(tr.r, O::EffectAssumed, R::SuccessOverCap);
            CHECK(tr.r.core.status == 200);
        }
        CHECK(tr.r.core.response_body.size() <= 1024 * 1024);
        check_b5(mem);
    }
    const auto cs = settled(l, static_cast<std::size_t>(n) + 1);
    INFO(describe(cs));
    for (const auto& x : cs) {
        CHECK_FALSE(x.response_complete); // the client stopped reading
        // Recorded: what the server wrote (kernel buffers included); the Part B check "accepted <=
        // C + 1 MiB" needs the client-side window, which the fixture cannot pin (open question).
        UNSCOPED_INFO("server wrote " << x.app_bytes_sent << " B on #" << x.index);
    }
}

TEST_CASE("partb T7f: br and gzip bodies stay encoded; the cap is on wire bytes (B5, NB2)",
          "[outbound_transport_partb][.]") {
    const int n = partb_n(kNTiming);
    const bool br = GENERATE(true, false);
    CAPTURE(br);
    fv::Response r;
    if (br) {
        static const std::string kBr = brotli_of_zeros(1ull << 30); // expands to 1 GiB
        r.headers = {{"Content-Encoding", "br"}};
        r.body = kBr;
    } else {
        r.headers = {{"Content-Encoding", "gzip"}};
        r.body = std::string("\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff", 10) + body_of_size(4096);
    }
    REQUIRE(r.body.size() <= 1024 * 1024);
    fv::Listener l{every_connection(fv::Script::respond(r))};
    REQUIRE(l.ok());

    // Positive control: decompression on. br expands past the cap; gzip fails after the 200
    // (this build has no zlib).
    {
        httplib::Client ctl("127.0.0.1", l.port());
        ctl.set_decompress(true);
        std::uint64_t decoded = 0;
        int status = 0;
        httplib::Request req;
        req.method = "GET";
        req.path = "/control";
        req.response_handler = [&](const httplib::Response& res) {
            status = res.status;
            return true;
        };
        req.content_receiver = [&](const char*, std::size_t len, std::size_t, std::size_t) {
            decoded += len;
            return decoded < (8ull << 20);
        };
        const auto res = ctl.send(req);
        CHECK(status == 200);
        if (br)
            CHECK(decoded >= (8ull << 20));
        else
            CHECK_FALSE(static_cast<bool>(res));
    }

    ob::HttplibOutboundTransport t(test_config());
    MemSampler mem;
    (void)t.send(request(l.url()), deadline_in(5s)); // warm-up
    for (int i = 0; i < n; ++i) {
        CAPTURE(i);
        mem.rebase();
        const auto tr = timed_send(t, request(l.url()), deadline_in(5s));
        YUZU_CHECK_SEND(tr.r, O::EffectAssumed, R::SuccessBodyEncoded);
        CHECK(tr.r.core.status == 200);
        CHECK(tr.r.core.body_not_identity);
        CHECK(tr.r.core.response_body.empty());
        check_b5(mem);
    }
}

TEST_CASE("partb T7g: a truncated body is EffectAssumed SuccessTruncated (R5.6)",
          "[outbound_transport_partb][.]") {
    const int n = partb_n(kNTiming);
    fv::Response r;
    r.body = body_of_size(500, 't');
    r.declared_length = 1000;
    auto s = fv::Script::respond(r);
    s.after = fv::After::Fin;
    fv::Listener l{every_connection(s)};
    REQUIRE(l.ok());
    ob::HttplibOutboundTransport t(test_config());
    for (int i = 0; i < n; ++i) {
        CAPTURE(i);
        const auto tr = timed_send(t, post(l.url(), "{}"), deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::EffectAssumed, R::SuccessTruncated);
        CHECK(tr.r.core.status == 200);
    }
    const auto cs = settled(l, static_cast<std::size_t>(n));
    INFO(describe(cs));
    CHECK(cs.size() == static_cast<std::size_t>(n));
    for (const auto& x : cs) {
        CHECK(x.body_complete); // 1 complete request per run
        CHECK(x.fin_sent);      // positive control: 500 bytes then FIN
        check_kernel_view_plain(x);
    }
}

TEST_CASE("partb T7h: within the cap, complete: Definite, body intact (control for T7)",
          "[outbound_transport_partb][.]") {
    const int n = partb_n(kNSingle);
    std::string body(64 * 1024, '\0');
    for (std::size_t i = 0; i < body.size(); ++i)
        body[i] = static_cast<char>((i * 131 + 7) & 0xff);
    fv::Response r;
    r.body = body;
    fv::Listener l{every_connection(fv::Script::respond(r))};
    REQUIRE(l.ok());
    ob::HttplibOutboundTransport t(test_config());
    for (int i = 0; i < n; ++i) {
        CAPTURE(i);
        const auto tr = timed_send(t, post(l.url(), "{}"), deadline_in(3s));
        YUZU_CHECK_SEND(tr.r, O::Definite, R::Complete);
        CHECK(tr.r.core.response_body == body);
        CHECK(tr.r.release.decision.clean());
    }
    const auto cs = settled(l, static_cast<std::size_t>(n));
    CHECK(cs.size() == static_cast<std::size_t>(n));
    for (const auto& x : cs)
        CHECK(x.body_complete);
}

// ── Stage 2 shapes: T4a-d (EC2, NB1), T4f-i (B5), T5a, T5b; Stage 3 EF-200-big ─

TEST_CASE("partb T4a-d: drips before and after the status, by D + 500 ms (EC2, A-NB1)",
          "[outbound_transport_partb][.]") {
    // TIMING: D = 1.5 s; every run ends by D + 500 ms, not before D - 50 ms.
    const int n = partb_n(kNTiming);
    struct Case {
        const char* name;
        fv::Script script;
        O outcome;
        R reason;
    };
    const auto c = GENERATE(
        Case{"T4a status line", fv::Script::drip_status_line(), O::Ambiguous, R::DeadlineExceeded},
        // T4b: the status line (200) has been read when the deadline cuts the call, so the status
        // fact is 200 (d2 line 53: the handler's status, else httplib's); the request body was
        // handed and no ack sample was taken (the handler never ran), so classify step 3
        // (d2.1 A-NS1 item 3) gives FinalAckUnsampled. Still Ambiguous, never NotSent.
        Case{"T4b headers", fv::Script::drip_headers(), O::Ambiguous, R::FinalAckUnsampled},
        Case{"T4c Content-Length body", fv::Script::drip_body(fv::Framing::Length),
             O::EffectAssumed, R::SuccessDeadline},
        Case{"T4d chunked body", fv::Script::drip_body(fv::Framing::Chunked), O::EffectAssumed,
             R::SuccessDeadline},
        Case{"NB1 close-delimited body", fv::Script::drip_body(fv::Framing::CloseDelimited),
             O::EffectAssumed, R::SuccessDeadline});
    CAPTURE(c.name);
    fv::Listener l{every_connection(c.script)};
    REQUIRE(l.ok());
    ob::HttplibOutboundTransport t(test_config());
    const Ms dur = 1500ms;
    std::vector<std::vector<fv::ConnectionSnapshot>> at_return;
    for (int i = 0; i < n; ++i) {
        CAPTURE(i);
        const auto d = deadline_in(dur);
        const auto tr = timed_send(t, post(l.url(), body_of_size(512)), d);
        at_return.push_back(l.snapshot_now());
        INFO("returned " << ms_after_deadline(tr, d) << " ms after D");
        YUZU_CHECK_SEND(tr.r, c.outcome, c.reason);
        if (c.outcome == O::EffectAssumed)
            CHECK(tr.r.core.status == 200); // status captured
        CHECK(tr.returned_at >= d.at - 50ms);
        CHECK(within_hard_end(tr, d));
        CHECK(tr.r.release.decision.reason == ob::CleanReason::NotMarked);
    }
    const auto cs = settled(l, static_cast<std::size_t>(n));
    INFO(describe(cs));
    CHECK(cs.size() == static_cast<std::size_t>(n)); // 1 connection per run
    for (const auto& x : cs) {
        CHECK(x.body_complete); // 1 complete request
        // Positive control: the server was still dripping when the client left.
        CHECK_FALSE(x.response_complete);
        CHECK(x.end_reason != "cap");
        check_kernel_view_plain(x);
    }
    for (const auto& s : at_return)
        check_no_payload_after_return(s, l.records());
}

TEST_CASE("partb T4f-i: an endless 100 Continue flood ends by D + 500 ms, memory bounded (B5)",
          "[outbound_transport_partb][.]") {
    // TIMING: D = 1.5 s; the flood defeats set_max_timeout alone, only the watchdog ends it.
    const int n = partb_n(kNTiming);
    fv::Listener l{every_connection(fv::Script::flood_100_continue())};
    REQUIRE(l.ok());
    ob::HttplibOutboundTransport t(test_config());
    MemSampler mem;
    (void)t.send(post(l.url(), "{}"), deadline_in(1500ms)); // warm-up, uncounted
    for (int i = 0; i < n; ++i) {
        CAPTURE(i);
        mem.rebase();
        const auto d = deadline_in(1500ms);
        const auto tr = timed_send(t, post(l.url(), "{}"), d);
        INFO("returned " << ms_after_deadline(tr, d) << " ms after D");
        YUZU_CHECK_SEND(tr.r, O::Ambiguous, R::DeadlineExceeded);
        CHECK(within_hard_end(tr, d));
        check_b5(mem);
    }
    const auto cs = settled(l, static_cast<std::size_t>(n) + 1);
    INFO(describe(cs));
    for (const auto& x : cs) {
        CHECK(x.body_complete);
        CHECK(x.app_bytes_sent >= 64 * 1024); // positive control: it really flooded
    }
}

TEST_CASE("partb T5a: a dripped ServerHello ends by D + 500 ms, NotSent",
          "[outbound_transport_partb][.]") {
    // TIMING: D = 1.5 s, the handshake never finishes.
    const int n = partb_n(kNTiming);
    fv::Listener l{every_connection(fv::Script::drip_server_hello(Ms(200)), true)};
    REQUIRE(l.ok());
    ob::HttplibOutboundTransport t(test_config(), fixed_lookup({"127.0.0.1"}),
                                   std::make_shared<net::ResolverPool>());
    for (int i = 0; i < n; ++i) {
        CAPTURE(i);
        const auto d = deadline_in(1500ms);
        const auto tr = timed_send(t, post(l.host_url(), "{}"), d);
        INFO("returned " << ms_after_deadline(tr, d) << " ms after D");
        CHECK(tr.r.core.outcome != O::Definite);
        // The cut came before the header writer: the A-NN1 reason.
        YUZU_CHECK_SEND(tr.r, O::NotSent, R::DeadlineDuringConnect);
        CHECK(within_hard_end(tr, d));
    }
    const auto cs = settled(l, static_cast<std::size_t>(n));
    INFO(describe(cs));
    for (const auto& x : cs) {
        CHECK_FALSE(x.tls_handshake_done);
        CHECK(x.app_bytes_sent >= 5); // the run's own trigger: the drip was going on
    }
}

TEST_CASE("partb T5b: a stalled 8 MiB upload ends by D + 500 ms with RST, nothing after return",
          "[outbound_transport_partb][.]") {
    // TIMING: D = 1.5 s, write timeout 10 s: only the watchdog can end it at D.
    const int n = partb_n(kNTiming);
    const bool tls = GENERATE(false, true);
    CAPTURE(tls);
    fv::Script s;
    s.read = fv::Read::Request;
    s.body_read_chunk = 32 * 1024;
    s.body_read_interval = Ms(500);
    s.read_timeout = Ms(10000);
    s.action = fv::Action::Hold;
    fv::ListenerOptions o = every_connection(s, tls);
    o.rcvbuf = 16384;
    fv::Listener l{o};
    REQUIRE(l.ok());
    auto cfg = test_config();
    cfg.write_timeout = std::chrono::seconds(10);
    ob::HttplibOutboundTransport t(cfg, fixed_lookup({"127.0.0.1"}),
                                   std::make_shared<net::ResolverPool>());
    const std::string body = body_of_size(8u << 20);
    std::vector<std::vector<fv::ConnectionSnapshot>> at_return;
    for (int i = 0; i < n; ++i) {
        CAPTURE(i);
        const auto d = deadline_in(1500ms);
        const auto tr = timed_send(t, post(l.host_url(), body), d);
        at_return.push_back(l.snapshot_now());
        INFO("returned " << ms_after_deadline(tr, d) << " ms after D");
        YUZU_CHECK_SEND(tr.r, O::Ambiguous, R::DeadlineExceeded);
        CHECK(within_hard_end(tr, d));
        CHECK(tr.r.release.decision.reason == ob::CleanReason::NotMarked); // abortive
    }
    const auto cs = settled(l, static_cast<std::size_t>(n));
    INFO(describe(cs));
    CHECK(cs.size() == static_cast<std::size_t>(n));
    for (const auto& x : cs) {
        CHECK(x.body_bytes_received > 0);
        CHECK(x.body_bytes_received < body.size());
        CHECK(x.peer_reset); // RST at return (J1: a FIN here leaked queued bytes afterwards)
        CHECK_FALSE(x.peer_closed);
    }
    for (const auto& snap : at_return)
        check_no_payload_after_return(snap, l.records());
}

TEST_CASE("partb EF-200-big: 200 on the head of an 8 MiB upload is Ambiguous FinalMidBody (NS1)",
          "[outbound_transport_partb][.]") {
    // TIMING: D = 1.5 s; the write blocks until the watchdog cuts it.
    const int n = partb_n(kNTiming);
    const bool tls = GENERATE(false, true);
    CAPTURE(tls);
    fv::ListenerOptions o = every_connection(fv::Script::early_final(200), tls);
    o.rcvbuf = 16384;
    fv::Listener l{o};
    REQUIRE(l.ok());
    ob::HttplibOutboundTransport t(test_config(), fixed_lookup({"127.0.0.1"}),
                                   std::make_shared<net::ResolverPool>());
    const std::string body = body_of_size(8u << 20);
    std::vector<std::vector<fv::ConnectionSnapshot>> at_return;
    for (int i = 0; i < n; ++i) {
        CAPTURE(i);
        const auto d = deadline_in(1500ms);
        const auto tr = timed_send(t, post(l.host_url(), body), d);
        at_return.push_back(l.snapshot_now());
        CHECK(tr.r.core.outcome == O::Ambiguous);
        // Stage 3 measured final_mid_body; without a status read the deadline reason stands.
        if (tr.r.core.status == 200)
            CHECK(tr.r.core.reason == R::FinalMidBody);
        else
            CHECK(tr.r.core.reason == R::DeadlineExceeded);
        CHECK(within_hard_end(tr, d));
    }
    const auto cs = settled(l, static_cast<std::size_t>(n));
    INFO(describe(cs));
    CHECK(cs.size() == static_cast<std::size_t>(n));
    for (const auto& x : cs) {
        CHECK(x.body_bytes_at_action == 0);
        CHECK(x.status_sent == 200);
        CHECK(x.peer_reset);
    }
    for (const auto& snap : at_return)
        check_no_payload_after_return(snap, l.records());
}

#endif // !YUZU_TSAN_BUILD
