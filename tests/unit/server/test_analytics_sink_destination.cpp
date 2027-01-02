/**
 * test_analytics_sink_destination.cpp -- #8277 (refs #663): the ClickHouse analytics sink's
 * destination guard (server/core/src/analytics_sink_destination.hpp, analytics_sinks.cpp).
 *
 * Part 1 is the pure parser table. Part 2 drives the real sink (`make_clickhouse_sink`) against
 * loopback httplib servers on ephemeral ports, with an injected resolver, so no DNS and no fixed
 * port is used. The sink's policy is DestinationPolicy::legacy_delivery(): the never-allowed tier
 * is refused, loopback and private ranges are accepted, and the connect is pinned to the vetted
 * answer. A refusal leaves the batch in the outbox (send() returns false), counts
 * yuzu_server_analytics_sink_refused_total{cause}, and never opens a socket.
 */

#include "analytics_event_store.hpp"
#include "analytics_sink_destination.hpp"

#include "../test_log_capture.hpp"

#include <catch2/catch_test_macros.hpp>

#include <httplib.h>
#include <yuzu/metrics.hpp>

#include <atomic>
#include <chrono>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace yuzu::server;

namespace {

ClickHouseTarget must_parse(const std::string& url) {
    auto t = parse_clickhouse_url(url);
    REQUIRE(t.has_value());
    return *t;
}

net::ResolveResult answer(std::vector<std::string> a) {
    net::ResolveResult r;
    r.status = a.empty() ? net::ResolveStatus::kNotFound : net::ResolveStatus::kOk;
    r.addresses = std::move(a);
    return r;
}

/// One loopback server per test case. `mode` selects what /?... answers.
struct CH {
    httplib::Server svr;
    std::thread th;
    int port = 0;
    std::atomic<int> hits{0};
    std::mutex mu;
    std::string host_header;
    std::string user_header;
    std::string key_header;
    std::string mode{"ok"};
    std::string redirect_to;

    CH() {
        svr.Post("/", [this](const httplib::Request& req, httplib::Response& res) {
            ++hits;
            std::string m;
            {
                std::lock_guard lk(mu);
                host_header = req.get_header_value("Host");
                user_header = req.get_header_value("X-ClickHouse-User");
                key_header = req.get_header_value("X-ClickHouse-Key");
                m = mode;
            }
            if (m == "ok") {
                res.status = 200;
            } else if (m == "big") {
                res.status = 200;
                res.set_content(std::string(2 * 1024 * 1024, 'D'), "text/plain");
            } else if (m == "bigchunked") {
                res.status = 200;
                res.set_chunked_content_provider(
                    "text/plain", [sent = std::size_t{0}](std::size_t, httplib::DataSink& sink) mutable {
                        if (sent >= 2 * 1024 * 1024) {
                            sink.done();
                            return true;
                        }
                        static const std::string chunk(64 * 1024, 'E');
                        sink.write(chunk.data(), chunk.size());
                        sent += chunk.size();
                        return true;
                    });
            } else if (m == "err") {
                res.status = 500;
                res.set_content("Code: 60. DB::Exception: Table yuzu.nope does not exist\n\x01\x1b[31m",
                                "text/plain");
            } else if (m == "nocontent") {
                res.status = 204;
            } else if (m == "redirect") {
                res.status = 302;
                std::lock_guard lk(mu);
                res.set_header("Location", redirect_to);
            }
        });
        port = svr.bind_to_any_port("127.0.0.1");
        REQUIRE(port > 0);
        th = std::thread([this] { svr.listen_after_bind(); });
        svr.wait_until_ready();
    }
    ~CH() {
        svr.stop();
        th.join();
    }
    void set_mode(std::string m) {
        std::lock_guard lk(mu);
        mode = std::move(m);
    }
    std::string host() {
        std::lock_guard lk(mu);
        return host_header;
    }
};

std::vector<AnalyticsEvent> one_event() {
    AnalyticsEvent e;
    e.event_type = "test.event";
    return {e};
}

std::string counter_line(yuzu::MetricsRegistry& m, const std::string& cause) {
    const auto text = m.serialize();
    const std::string needle = "yuzu_server_analytics_sink_refused_total{cause=\"" + cause + "\"} ";
    const auto p = text.find(needle);
    if (p == std::string::npos)
        return "absent";
    const auto e = text.find('\n', p);
    return text.substr(p + needle.size(), e - p - needle.size());
}

std::unique_ptr<AnalyticsEventSink> sink_for(const std::string& url, yuzu::MetricsRegistry* m,
                                             net::LookupFn lookup = {}, const std::string& user = "",
                                             const std::string& pass = "",
                                             std::shared_ptr<net::ResolverPool> pool = {}) {
    return make_clickhouse_sink(must_parse(url), "yuzu", "yuzu_events", user, pass,
                                ClickHouseSinkOptions{m, std::move(lookup), std::move(pool)});
}

} // namespace

// ── Part 1: the parser ─────────────────────────────────────────────────────

TEST_CASE("parse_clickhouse_url: accepted shapes and the rebuilt origin", "[analytics_sink][parse]") {
    struct Row { const char* in; const char* origin; int port; };
    for (const Row& r : {Row{"http://h:8123", "http://h:8123", 8123},
                         Row{"https://h", "https://h:8123", 8123},
                         Row{"h:9000", "http://h:9000", 9000},
                         Row{"h", "http://h:8123", 8123},
                         Row{"http://h:8123/", "http://h:8123", 8123},
                         Row{"HTTP://Host.Example:80", "http://Host.Example:80", 80},
                         Row{"http://[::1]:8123", "http://[::1]:8123", 8123},
                         Row{"http://[::1]", "http://[::1]:8123", 8123},
                         Row{"https://ch.internal:65535", "https://ch.internal:65535", 65535}}) {
        INFO(r.in);
        const auto t = parse_clickhouse_url(r.in);
        REQUIRE(t.has_value());
        CHECK(t->origin == r.origin);
        CHECK(t->port == r.port);
    }
}

TEST_CASE("parse_clickhouse_url: refused shapes", "[analytics_sink][parse]") {
    for (const char* in : {"", "http://", "http://:8123", "http://h:0", "http://h:70000",
                           "http://h:abc", "http://h:", "http://h:-1",
                           "ftp://h:8123", "clickhouse://h:9000", "ws://h",
                           "http://user:pa55@h:8123", "http://user@h", "http://h?user=a&password=b",
                           "http://h/?user=a", "http://h#frag", "http://h/path", "http://h/a/b",
                           "http://h\r\nX: y", "http://h\x01", "http://h:8123 ", "http://h h",
                           "http://a%2fb", "http://h:80:90", "http://::1", "http://[::1", "http://[::ffff:10.0.0.1]", "http://[64:ff9b::10.0.0.1]",
                           "http://[]:80", "http://[::g]:80", "http://[::1]x", "http://[fe80::1%25eth0]",
                           "http://exa$mple"}) {
        INFO(in);
        CHECK_FALSE(parse_clickhouse_url(in).has_value());
    }
}

TEST_CASE("parse_clickhouse_url: the never-allowed tier is refused at parse; the opt-in-free tier is accepted",
          "[analytics_sink][parse][security]") {
    for (const char* in :
         {"http://169.254.169.254", "http://169.254.169.254:80", "http://[fe80::1]",
          "http://0.0.0.0", "http://224.0.0.1", "http://255.255.255.255", "http://100.100.100.200",
          "http://2852039166", "http://0xa9fea9fe", "http://0251.0376.0251.0376", "http://0",
          "http://[::ffff:169.254.169.254]", "http://192.0.0.192", "http://[::ffff:c000:c0]",
          "http://[fd00:ec2::1]", "http://[fd00:ec2:ffff:ffff:ffff:ffff:ffff:ffff]",
          "http://[fd20:ce::254]", "http://[fd00:c1::a9fe:a9fe]"}) {
        INFO(in);
        const auto t = parse_clickhouse_url(in);
        CHECK_FALSE(t.has_value());
    }
    // Loopback, RFC 1918, carrier-grade NAT and unique-local are accepted by design (legacy tier):
    // a later tightening has to change this table.
    for (const char* in :
         {"http://127.0.0.1:8123", "http://localhost:8123", "http://[::1]:8123", "http://10.0.0.5",
          "http://192.168.1.10:8123", "http://172.16.0.1", "http://100.64.0.1", "http://[fd00::1]",
          "http://192.0.0.191", "http://192.0.0.193", "http://[fd00:ec3::1]",
          "http://[fd20:ce::253]", "http://[fd00:c1::a9fe:a9fd]"}) {
        INFO(in);
        CHECK(parse_clickhouse_url(in).has_value());
    }
}

TEST_CASE("parse_clickhouse_url: the error never contains the value", "[analytics_sink][parse][security]") {
    const auto t = parse_clickhouse_url("http://admin:pa55@h:8123");
    REQUIRE_FALSE(t.has_value());
    CHECK(t.error().find("pa55") == std::string::npos);
    CHECK(t.error().find("admin") == std::string::npos);
}

TEST_CASE("is_valid_clickhouse_identifier", "[analytics_sink][parse]") {
    CHECK(is_valid_clickhouse_identifier("yuzu", false));
    CHECK(is_valid_clickhouse_identifier("yuzu_events2", false));
    CHECK_FALSE(is_valid_clickhouse_identifier("", false));
    CHECK_FALSE(is_valid_clickhouse_identifier("a.b", false));
    CHECK(is_valid_clickhouse_identifier("db.tbl", true));
    CHECK_FALSE(is_valid_clickhouse_identifier(".a", true));
    CHECK_FALSE(is_valid_clickhouse_identifier("a.", true));
    CHECK_FALSE(is_valid_clickhouse_identifier("a..b", true));
    CHECK_FALSE(is_valid_clickhouse_identifier("a.b.c", true));
    CHECK_FALSE(is_valid_clickhouse_identifier(".", true));
    CHECK(is_valid_clickhouse_identifier("my-db", false, true));
    CHECK_FALSE(is_valid_clickhouse_identifier("my-db", false));
    CHECK_FALSE(is_valid_clickhouse_identifier("my-tbl", true));
    CHECK_FALSE(is_valid_clickhouse_identifier("a b", true));
    CHECK_FALSE(is_valid_clickhouse_identifier("a&query=x", true));
    CHECK_FALSE(is_valid_clickhouse_identifier("a;drop", true));
    CHECK_FALSE(is_valid_clickhouse_identifier(std::string(129, 'a'), true));
}

TEST_CASE("escape_body_prefix_for_log: control bytes and backslash are escaped", "[analytics_sink]") {
    CHECK(escape_body_prefix_for_log("ok") == "ok");
    CHECK(escape_body_prefix_for_log("a\nb") == "a\\x0ab");
    CHECK(escape_body_prefix_for_log(std::string("\x1b[31m")) == "\\x1b[31m");
    CHECK(escape_body_prefix_for_log("\\") == "\\x5c");
}

// ── Part 2: the sink ───────────────────────────────────────────────────────

TEST_CASE("ClickHouse sink: a refused literal sends nothing and counts the refusal",
          "[analytics_sink][security]") {
    yuzu::MetricsRegistry m;
    // A never-allowed literal cannot be parsed, so the refusal at delivery is exercised through a
    // NAME whose resolver answer is in the refused tier.
    auto sink = sink_for("http://metadata.test:8123", &m, [](const std::string&) {
        return answer({"169.254.169.254"});
    }, "u", "pa55");
    auto ev = one_event();
    CHECK_FALSE(sink->send(ev));
    CHECK(counter_line(m, "destination_refused") == "1");
    CHECK(counter_line(m, "destination_unresolved") == "absent");
}

TEST_CASE("ClickHouse sink: one refused answer among public ones refuses the whole answer",
          "[analytics_sink][security]") {
    yuzu::MetricsRegistry m;
    auto sink = sink_for("http://mixed.test:8123", &m, [](const std::string&) {
        return answer({"93.184.216.34", "169.254.169.254"});
    });
    auto ev = one_event();
    CHECK_FALSE(sink->send(ev));
    CHECK(counter_line(m, "destination_refused") == "1");
}

TEST_CASE("ClickHouse sink: a name resolving to 192.0.0.192 or an IPv6 cloud metadata address is refused",
          "[analytics_sink][security]") {
    for (const char* resolved :
         {"192.0.0.192", "fd00:ec2::1", "fd20:ce::254", "fd00:c1::a9fe:a9fe"}) {
        CAPTURE(resolved);
        yuzu::MetricsRegistry m;
        const std::string text = resolved;
        auto sink = sink_for("http://added.test:8123", &m,
                             [text](const std::string&) { return answer({text}); });
        auto ev = one_event();
        CHECK_FALSE(sink->send(ev));
        CHECK(counter_line(m, "destination_refused") == "1");
    }
}

TEST_CASE("ClickHouse sink: an unresolved name fails closed", "[analytics_sink][security]") {
    yuzu::MetricsRegistry m;
    auto sink = sink_for("http://nx.test:8123", &m, [](const std::string&) { return answer({}); });
    auto ev = one_event();
    CHECK_FALSE(sink->send(ev));
    CHECK(counter_line(m, "destination_unresolved") == "1");
}

TEST_CASE("ClickHouse sink: a busy resolver pool is a transient refusal", "[analytics_sink]") {
    yuzu::MetricsRegistry m;
    auto tiny = std::make_shared<net::ResolverPool>(0);
    auto sink = sink_for("http://busy.test:8123", &m,
                         [](const std::string&) { return answer({"127.0.0.1"}); }, "", "", tiny);
    auto ev = one_event();
    CHECK_FALSE(sink->send(ev));
    CHECK(counter_line(m, "destination_resolver_busy") == "1");
}

TEST_CASE("ClickHouse sink: a name resolving to loopback is allowed and the connect is pinned",
          "[analytics_sink]") {
    CH ch;
    yuzu::MetricsRegistry m;
    // `ch.test` does not resolve anywhere real: it connects only because the vetted answer is pinned.
    auto sink = sink_for("http://ch.test:" + std::to_string(ch.port), &m,
                         [](const std::string&) { return answer({"127.0.0.1"}); }, "ck", "pa55");
    auto ev = one_event();
    CHECK(sink->send(ev));
    CHECK(ch.hits == 1);
    CHECK(ch.host() == "ch.test:" + std::to_string(ch.port));
    CHECK(counter_line(m, "destination_refused") == "absent");
}

TEST_CASE("ClickHouse sink: a refusal is counted and logged, and no credential reaches the log",
          "[analytics_sink][security]") {
    // The destination server listens on loopback while the vetted answer is link-local, so this
    // case pins the observable half of the refusal: the cause counter, the declined warning and the
    // absence of the credential in it. `hits == 0` alone could not fail if the vet were removed (the
    // connect would go to an unresolvable name), so it is not offered as proof of "no socket".
    CH ch;
    yuzu::MetricsRegistry m;
    auto sink = sink_for("http://meta.test:" + std::to_string(ch.port), &m,
                         [](const std::string&) { return answer({"169.254.169.254"}); }, "ck", "pa55zz");
    auto ev = one_event();
    std::string logs;
    {
        yuzu::test::LogCapture cap;
        CHECK_FALSE(sink->send(ev));
        cap.stop();
        logs = cap.text();
    }
    CHECK(ch.hits == 0);
    CHECK(counter_line(m, "destination_refused") == "1");
    CHECK(logs.find("declined") != std::string::npos);
    CHECK(logs.find("pa55zz") == std::string::npos);
}

TEST_CASE("ClickHouse sink: the next vetted address is tried only after a failed connect",
          "[analytics_sink]") {
    CH ch;
    yuzu::MetricsRegistry m;
    // 127.0.0.2 has no listener on this port (the server is bound to 127.0.0.1 only), so the first
    // connect fails and the batch goes to the second vetted address exactly once.
    auto sink = sink_for("http://fb.test:" + std::to_string(ch.port), &m,
                         [](const std::string&) { return answer({"127.0.0.2", "127.0.0.1"}); },
                         "ck", "pa55");
    auto ev = one_event();
    CHECK(sink->send(ev));
    CHECK(ch.hits == 1);
}

TEST_CASE("ClickHouse sink: a literal loopback host connects and sends the credential headers",
          "[analytics_sink]") {
    CH ch;
    auto sink = sink_for("http://127.0.0.1:" + std::to_string(ch.port), nullptr, {}, "ck", "pa55");
    auto ev = one_event();
    CHECK(sink->send(ev));
    CHECK(ch.hits == 1);
    std::lock_guard lk(ch.mu);
    CHECK(ch.user_header == "ck");
    CHECK(ch.key_header == "pa55");
}

TEST_CASE("ClickHouse sink: an over-cap 200 answer is a delivered batch", "[analytics_sink]") {
    CH ch;
    auto sink = sink_for("http://127.0.0.1:" + std::to_string(ch.port), nullptr);
    auto ev = one_event();
    ch.set_mode("big");
    CHECK(sink->send(ev));
    ch.set_mode("bigchunked");
    CHECK(sink->send(ev));
    ch.set_mode("nocontent");
    CHECK_FALSE(sink->send(ev)); // only 200 is success
    ch.set_mode("err");
    CHECK_FALSE(sink->send(ev));
    ch.set_mode("ok");
    CHECK(sink->send(ev));
}

TEST_CASE("ClickHouse sink: a redirect is never followed", "[analytics_sink][security]") {
    CH first;
    CH second;
    first.set_mode("redirect");
    {
        std::lock_guard lk(first.mu);
        first.redirect_to = "http://127.0.0.1:" + std::to_string(second.port) + "/";
    }
    auto sink = sink_for("http://127.0.0.1:" + std::to_string(first.port), nullptr, {}, "ck", "pa55");
    auto ev = one_event();
    CHECK_FALSE(sink->send(ev));
    CHECK(first.hits == 1);
    CHECK(second.hits == 0);
}

TEST_CASE("ClickHouse sink: a failure logs a bounded, escaped diagnostic and never a credential",
          "[analytics_sink][security]") {
    CH ch;
    ch.set_mode("err");
    auto sink = sink_for("http://127.0.0.1:" + std::to_string(ch.port), nullptr, {}, "ck", "pa55zz");
    auto ev = one_event();
    std::string logs;
    {
        yuzu::test::LogCapture cap;
        CHECK_FALSE(sink->send(ev));
        cap.stop();
        logs = cap.text();
    }
    CHECK(logs.find("Table yuzu.nope does not exist") != std::string::npos);
    CHECK(logs.find("\x1b") == std::string::npos);
    CHECK(logs.find("\\x1b") != std::string::npos);
    CHECK(logs.find("pa55zz") == std::string::npos);
    CHECK(sink->name() == "clickhouse:http://127.0.0.1:" + std::to_string(ch.port));
}

TEST_CASE("ClickHouse sink: a connection failure names the origin only", "[analytics_sink][security]") {
    // An ephemeral port that was just released, so nothing is listening on it.
    int dead_port = 0;
    {
        CH gone;
        dead_port = gone.port;
    }
    const std::string origin = "http://127.0.0.1:" + std::to_string(dead_port);
    auto sink = sink_for(origin, nullptr, {}, "ck", "pa55zz");
    auto ev = one_event();
    std::string logs;
    {
        yuzu::test::LogCapture cap;
        CHECK_FALSE(sink->send(ev));
        cap.stop();
        logs = cap.text();
    }
    CHECK(logs.find(origin) != std::string::npos);
    CHECK(logs.find("pa55zz") == std::string::npos);
    CHECK(sink->name() == "clickhouse:" + origin);
}

TEST_CASE("ClickHouse sink: refusal warnings are throttled, the counter is not",
          "[analytics_sink]") {
    yuzu::MetricsRegistry m;
    auto sink = sink_for("http://meta.test:8123", &m,
                         [](const std::string&) { return answer({"169.254.169.254"}); });
    auto ev = one_event();
    std::string logs;
    {
        yuzu::test::LogCapture cap;
        for (int i = 0; i < 5; ++i)
            CHECK_FALSE(sink->send(ev));
        cap.stop();
        logs = cap.text();
    }
    CHECK(counter_line(m, "destination_refused") == "5");
    std::size_t n = 0;
    for (auto p = logs.find("declined"); p != std::string::npos; p = logs.find("declined", p + 1))
        ++n;
    CHECK(n == 1);
    CHECK(logs.find("169.254") == std::string::npos); // never the address
}

TEST_CASE("is_plain_http_to_public: only http, only a Public vetted address", "[analytics_sink]") {
    const auto http = must_parse("http://h:8123");
    const auto https = must_parse("https://h:8123");
    VettedDestination pub;
    pub.verdict = DestinationVerdict::Allow;
    pub.host = "h";
    pub.pinned_ips = {"93.184.216.34"};
    VettedDestination priv = pub;
    priv.pinned_ips = {"10.0.0.5"};
    VettedDestination lit_pub;
    lit_pub.verdict = DestinationVerdict::Allow;
    lit_pub.host = "93.184.216.34";
    VettedDestination lit_loop;
    lit_loop.verdict = DestinationVerdict::Allow;
    lit_loop.host = "127.0.0.1";
    CHECK(is_plain_http_to_public(http, pub));
    CHECK_FALSE(is_plain_http_to_public(https, pub));
    CHECK_FALSE(is_plain_http_to_public(http, priv));
    CHECK(is_plain_http_to_public(http, lit_pub));
    CHECK_FALSE(is_plain_http_to_public(http, lit_loop));
}

TEST_CASE("client_matches_target: the connection object must name exactly the judged host and port",
          "[analytics_sink][parse]") {
    CHECK(client_matches_target("10.0.0.1", 8123, "10.0.0.1", 8123));
    CHECK_FALSE(client_matches_target("10.0.0.1", 80, "10.0.0.1", 8123));
    CHECK_FALSE(client_matches_target("10.0.0.2", 8123, "10.0.0.1", 8123));
    // What httplib does with an origin it cannot parse: the whole text becomes the host, port 80.
    CHECK_FALSE(client_matches_target("http://[::ffff:10.0.0.1]:8123", 80, "::ffff:10.0.0.1", 8123));
}

TEST_CASE("httplib falls back to another host for an origin it cannot parse; the predicate catches it",
          "[analytics_sink][parse]") {
    httplib::Client bad("http://[::ffff:10.0.0.1]:8123");
    CHECK_FALSE(client_matches_target(bad.host(), bad.port(), "::ffff:10.0.0.1", 8123));
    httplib::Client good("http://[::ffff:a00:1]:8123");
    CHECK(client_matches_target(good.host(), good.port(), "::ffff:a00:1", 8123));
}

TEST_CASE("ClickHouseSink::send: a client not pointed at the judged host is declined and counted",
          "[analytics_sink][security]") {
    yuzu::MetricsRegistry m;
    // Built by hand, bypassing the parser: httplib cannot parse this origin and would fall back to
    // the whole text as a host on port 80, while the judged host is the IPv6 literal.
    ClickHouseTarget t{"http", "::ffff:10.0.0.1", 8123, "http://[::ffff:10.0.0.1]:8123"};
    auto sink = make_clickhouse_sink(t, "yuzu", "yuzu_events", "", "",
                                     ClickHouseSinkOptions{&m, {}, {}});
    auto ev = one_event();
    CHECK_FALSE(sink->send(ev));
    CHECK(counter_line(m, "destination_mismatch") == "1");
    CHECK(counter_line(m, "destination_refused") == "absent");
}
