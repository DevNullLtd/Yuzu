/**
 * test_outbound_http_client.cpp: the response policy every server outbound httplib client gets
 * from `harden_outbound_client` (server/core/src/outbound_http_client.hpp, #8209).
 *
 * Loopback httplib::Server on an ephemeral port (no fixed port, no sleep beyond the readiness
 * wait). The lexical gate tests/test_server_http_no_decompress_lexical.py pins that every client
 * in server/core/src is built through the helper; these cases pin what the helper does.
 */

#include "../../../server/core/src/outbound_http_client.hpp"

#include <catch2/catch_test_macros.hpp>

#include <brotli/encode.h>

#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace yuzu::server;

namespace {

std::string brotli_encode(const std::string& in) {
    std::string out(BrotliEncoderMaxCompressedSize(in.size()), '\0');
    size_t n = out.size();
    REQUIRE(BrotliEncoderCompress(5, 22, BROTLI_MODE_GENERIC, in.size(),
                                  reinterpret_cast<const uint8_t*>(in.data()), &n,
                                  reinterpret_cast<uint8_t*>(out.data())) == BROTLI_TRUE);
    out.resize(n);
    return out;
}

/// One loopback server for a test case; records the Accept-Encoding of the last request.
struct Loopback {
    httplib::Server svr;
    std::thread th;
    int port = 0;
    std::mutex mu;
    std::string accept_encoding;
    std::string user_header;
    std::string posted_ct, posted_cl, posted_sig, posted_body;

    Loopback() {
        // Encoded before the server thread exists: a Catch2 assertion must not run on an httplib
        // worker thread, and a throw here must not leave a joinable std::thread behind.
        const std::string br_body = brotli_encode(std::string(4096, 'A'));
        const auto record = [this](const httplib::Request& req) {
            std::lock_guard lk(mu);
            accept_encoding = req.get_header_value("Accept-Encoding");
            user_header = req.get_header_value("X-Yuzu-Test");
        };
        svr.Get("/plain", [record](const httplib::Request& req, httplib::Response& res) {
            record(req);
            res.set_content("hello", "text/plain");
        });
        svr.Get("/br", [record, br_body](const httplib::Request& req, httplib::Response& res) {
            record(req);
            res.set_header("Content-Encoding", "br");
            res.set_content(br_body, "text/plain");
        });
        svr.Get("/big", [record](const httplib::Request& req, httplib::Response& res) {
            record(req);
            res.set_content(std::string((1024 * 1024) + 1, 'B'), "application/octet-stream");
        });
        svr.Get("/edge", [record](const httplib::Request& req, httplib::Response& res) {
            record(req);
            res.set_content(std::string(1024 * 1024, 'C'), "application/octet-stream");
        });
        svr.Post("/echo", [this](const httplib::Request& req, httplib::Response& res) {
            {
                std::lock_guard lk(mu);
                posted_ct = req.get_header_value("Content-Type");
                posted_cl = req.get_header_value("Content-Length");
                posted_sig = req.get_header_value("X-Yuzu-Signature");
                posted_body = req.body;
                accept_encoding = req.get_header_value("Accept-Encoding");
            }
            res.status = 202;
            res.set_content("ok", "text/plain");
        });
        svr.Post("/nocontent", [](const httplib::Request&, httplib::Response& res) { res.status = 204; });
        svr.Post("/notmodified", [](const httplib::Request&, httplib::Response& res) { res.status = 304; });
        svr.Post("/reset205", [](const httplib::Request&, httplib::Response& res) { res.status = 205; });
        svr.Post("/errbody", [](const httplib::Request&, httplib::Response& res) {
            res.status = 500;
            res.set_content("Code: 60. DB::Exception: no such table", "text/plain");
        });
        svr.Post("/errlong", [](const httplib::Request&, httplib::Response& res) {
            res.status = 500;
            res.set_content(std::string(4096, 'L'), "text/plain");
        });
        svr.Post("/errbr", [](const httplib::Request&, httplib::Response& res) {
            res.status = 500;
            res.set_header("Content-Encoding", "br");
            res.set_content("not-really-brotli", "text/plain");
        });
        svr.Post("/big", [](const httplib::Request&, httplib::Response& res) {
            res.status = 200;
            res.set_content(std::string((2 * 1024 * 1024), 'D'), "application/octet-stream");
        });
        svr.Post("/chunked", [](const httplib::Request&, httplib::Response& res) {
            res.status = 201;
            res.set_chunked_content_provider("application/octet-stream",
                                             [sent = std::size_t{0}](std::size_t, httplib::DataSink& sink) mutable {
                                                 if (sent >= 2 * 1024 * 1024) {
                                                     sink.done();
                                                     return true;
                                                 }
                                                 static const std::string chunk(64 * 1024, 'E');
                                                 sink.write(chunk.data(), chunk.size());
                                                 sent += chunk.size();
                                                 return true;
                                             });
        });
        port = svr.bind_to_any_port("127.0.0.1");
        REQUIRE(port > 0);
        th = std::thread([this] { svr.listen_after_bind(); });
        svr.wait_until_ready();
        if (!svr.is_running()) {
            // A throwing constructor skips the destructor; the joinable thread must not outlive it.
            svr.stop();
            th.join();
            FAIL("loopback server did not start");
        }
    }
    ~Loopback() {
        svr.stop();
        th.join();
    }
    std::string seen_accept_encoding() {
        std::lock_guard lk(mu);
        return accept_encoding;
    }
    std::string seen_user_header() {
        std::lock_guard lk(mu);
        return user_header;
    }
};

httplib::Response with_encodings(const std::vector<std::string>& lines) {
    httplib::Response r;
    for (const auto& l : lines)
        r.headers.emplace("Content-Encoding", l);
    return r;
}

} // namespace

TEST_CASE("harden_outbound_client: every request asks for identity, own headers or none",
          "[outbound_http_client]") {
    Loopback lb;
    httplib::Client cli("127.0.0.1", lb.port);
    harden_outbound_client(cli, OutboundBodyCap::Token);

    auto plain = cli.Get("/plain");
    REQUIRE(plain);
    CHECK(lb.seen_accept_encoding() == "identity");

    // The caller's own per-request headers (every real call site passes some) do not displace it.
    auto with_headers = cli.Get("/plain", httplib::Headers{{"X-Yuzu-Test", "1"}});
    REQUIRE(with_headers);
    CHECK(lb.seen_user_header() == "1");
    CHECK(lb.seen_accept_encoding() == "identity");
}

TEST_CASE("control: an unhardened client decodes a br body, so the refusal case is not vacuous",
          "[outbound_http_client]") {
    // Without CPPHTTPLIB_BROTLI_SUPPORT nothing decodes and the hardened case below would pass
    // whether or not the helper does its job. This pins that the build has the decoder.
    Loopback lb;
    httplib::Client cli("127.0.0.1", lb.port);
    auto res = cli.Get("/br");
    REQUIRE(res);
    CHECK(res->body == std::string(4096, 'A'));
}

TEST_CASE("harden_outbound_client: a Content-Encoding: br body is handed back as sent, never decoded",
          "[outbound_http_client]") {
    Loopback lb;
    httplib::Client cli("127.0.0.1", lb.port);
    harden_outbound_client(cli, OutboundBodyCap::Token);

    auto res = cli.Get("/br");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK_FALSE(response_is_identity_encoded(*res));
    CHECK(res->body == brotli_encode(std::string(4096, 'A')));
    CHECK(res->body != std::string(4096, 'A'));
}

TEST_CASE("harden_outbound_client: the body cap bounds the response; over-cap loses the status",
          "[outbound_http_client]") {
    Loopback lb;
    httplib::Client cli("127.0.0.1", lb.port);
    harden_outbound_client(cli, OutboundBodyCap::StatusOnly);

    // Exactly at the cap is read in full.
    auto edge = cli.Get("/edge");
    REQUIRE(edge);
    CHECK(edge->status == 200);
    CHECK(edge->body.size() == 1024 * 1024);

    // One byte over: the request fails and the Result is falsy with no Response. A caller that
    // needs the status of such an answer uses post_status_only (next cases).
    httplib::Client cli2("127.0.0.1", lb.port);
    harden_outbound_client(cli2, OutboundBodyCap::StatusOnly);
    auto big = cli2.Get("/big");
    CHECK_FALSE(static_cast<bool>(big));
    CHECK(big.error() != httplib::Error::Success);
}

TEST_CASE("post_status_only: an answer body over the cap still yields its status",
          "[outbound_http_client]") {
    Loopback lb;
    httplib::Client cli("127.0.0.1", lb.port);
    harden_outbound_client(cli, OutboundBodyCap::StatusOnly);

    // Content-Length body of 2 MiB.
    const auto big = post_status_only(cli, "/big", {}, "x", "application/json");
    CHECK(big.status == 200);
    CHECK(big.body_discarded);
    CHECK(big.error != httplib::Error::Success);

    // Chunked body of 2 MiB.
    httplib::Client cli2("127.0.0.1", lb.port);
    harden_outbound_client(cli2, OutboundBodyCap::StatusOnly);
    const auto chunked = post_status_only(cli2, "/chunked", {}, "x", "application/json");
    CHECK(chunked.status == 201);
    CHECK(chunked.body_discarded);

    // A small answer is an ordinary success.
    httplib::Client cli3("127.0.0.1", lb.port);
    harden_outbound_client(cli3, OutboundBodyCap::StatusOnly);
    const auto ok = post_status_only(cli3, "/echo", {}, "x", "application/json");
    CHECK(ok.status == 202);
    CHECK(ok.error == httplib::Error::Success);
    CHECK_FALSE(ok.body_discarded);

    // 204 has no body block, so httplib never calls the response_handler: the status must still
    // be recorded (the most common webhook acknowledgement).
    httplib::Client cli4("127.0.0.1", lb.port);
    harden_outbound_client(cli4, OutboundBodyCap::StatusOnly);
    const auto nc = post_status_only(cli4, "/nocontent", {}, "x", "application/json");
    CHECK(nc.status == 204);
    CHECK(nc.error == httplib::Error::Success);
    CHECK_FALSE(nc.body_discarded);

    // 304 and 205 are bodiless statuses that do reach the response_handler: each keeps its status.
    for (const auto& [path, want] : {std::pair<const char*, int>{"/notmodified", 304},
                                     std::pair<const char*, int>{"/reset205", 205}}) {
        httplib::Client c("127.0.0.1", lb.port);
        harden_outbound_client(c, OutboundBodyCap::StatusOnly);
        const auto r = post_status_only(c, path, {}, "x", "application/json");
        CHECK(r.status == want);
        CHECK(r.error == httplib::Error::Success);
        CHECK_FALSE(r.body_discarded);
    }

    // No server at all: no status, a connection error, nothing discarded.
    httplib::Client dead("127.0.0.1", 1);
    harden_outbound_client(dead, OutboundBodyCap::StatusOnly);
    const auto none = post_status_only(dead, "/echo", {}, "x", "application/json");
    CHECK(none.status == 0);
    CHECK(none.error == httplib::Error::Connection);
    CHECK_FALSE(none.body_discarded);
}

TEST_CASE("post_status_only: the wire request is the one Client::Post sends", "[outbound_http_client]") {
    Loopback lb;
    const std::string payload = R"({"event":"x","n":1})";
    const httplib::Headers hdrs{{"X-Yuzu-Signature", "sha256=abc"}, {"X-Yuzu-Event", "e"}};

    httplib::Client a("127.0.0.1", lb.port);
    harden_outbound_client(a, OutboundBodyCap::StatusOnly);
    REQUIRE(a.Post("/echo", hdrs, payload, "application/json"));
    std::string ct1, cl1, sig1, body1, ae1;
    {
        std::lock_guard lk(lb.mu);
        ct1 = lb.posted_ct; cl1 = lb.posted_cl; sig1 = lb.posted_sig; body1 = lb.posted_body;
        ae1 = lb.accept_encoding;
    }

    httplib::Client b("127.0.0.1", lb.port);
    harden_outbound_client(b, OutboundBodyCap::StatusOnly);
    REQUIRE(post_status_only(b, "/echo", hdrs, payload, "application/json").status == 202);
    std::lock_guard lk(lb.mu);
    CHECK(lb.posted_ct == ct1);
    CHECK(lb.posted_ct == "application/json");
    CHECK(lb.posted_cl == cl1);
    CHECK(lb.posted_cl == std::to_string(payload.size()));
    CHECK(lb.posted_sig == sig1);
    CHECK(lb.posted_sig == "sha256=abc");
    CHECK(lb.posted_body == body1);
    CHECK(lb.posted_body == payload);
    CHECK(lb.accept_encoding == ae1);
    CHECK(lb.accept_encoding == "identity");
}

TEST_CASE("harden_outbound_client: binds to Client, ClientImpl and SSLClient", "[outbound_http_client]") {
    httplib::ClientImpl impl("127.0.0.1", 1);
    harden_outbound_client(impl, OutboundBodyCap::Graph);
#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
    httplib::SSLClient tls("127.0.0.1", 1);
    harden_outbound_client(tls, OutboundBodyCap::NvdPage);
#endif
    SUCCEED();
}

TEST_CASE("OutboundBodyCap: closed nonzero set", "[outbound_http_client]") {
    CHECK(static_cast<std::size_t>(OutboundBodyCap::StatusOnly) == 1024UL * 1024);
    CHECK(static_cast<std::size_t>(OutboundBodyCap::Token) == 256UL * 1024);
    CHECK(static_cast<std::size_t>(OutboundBodyCap::Graph) == 16UL * 1024 * 1024);
    CHECK(static_cast<std::size_t>(OutboundBodyCap::NvdPage) == 100UL * 1024 * 1024);
}

TEST_CASE("response_is_identity_encoded: every line, every token, case-insensitive",
          "[outbound_http_client]") {
    CHECK(response_is_identity_encoded(with_encodings({})));
    CHECK(response_is_identity_encoded(with_encodings({"identity"})));
    CHECK(response_is_identity_encoded(with_encodings({"Identity"})));
    CHECK(response_is_identity_encoded(with_encodings({" IDENTITY "})));
    CHECK(response_is_identity_encoded(with_encodings({"identity, identity"})));
    CHECK_FALSE(response_is_identity_encoded(with_encodings({"br"})));
    CHECK_FALSE(response_is_identity_encoded(with_encodings({"gzip"})));
    CHECK_FALSE(response_is_identity_encoded(with_encodings({"identity, br"})));
    CHECK_FALSE(response_is_identity_encoded(with_encodings({"identity", "br"})));
    CHECK_FALSE(response_is_identity_encoded(with_encodings({"identityx"})));
    CHECK_FALSE(response_is_identity_encoded(with_encodings({"identit"})));
}

TEST_CASE("post_status_with_body_prefix: status plus a bounded body prefix",
          "[outbound_http_client]") {
    Loopback lb;
    const auto run = [&](const char* path) {
        httplib::Client c("127.0.0.1", lb.port);
        harden_outbound_client(c, OutboundBodyCap::StatusOnly);
        return post_status_with_body_prefix(c, path, {}, "x", "application/json");
    };

    const auto err = run("/errbody");
    CHECK(err.status == 500);
    CHECK(err.error == httplib::Error::Success);
    CHECK(err.body_prefix == "Code: 60. DB::Exception: no such table");
    CHECK(err.body_identity_encoded);

    // A long body keeps only the first kStatusBodyPrefixBytes.
    const auto longer = run("/errlong");
    CHECK(longer.status == 500);
    CHECK(longer.body_prefix == std::string(kStatusBodyPrefixBytes, 'L'));

    // Over the response cap, Content-Length and chunked: the receiver does not rescue the
    // exchange (the client cap still fails it) but the status is kept, body_discarded is set and
    // the prefix stays bounded.
    const auto big = run("/big");
    CHECK(big.status == 200);
    CHECK(big.body_discarded);
    CHECK(big.error != httplib::Error::Success);
    CHECK(big.body_prefix.size() <= kStatusBodyPrefixBytes);
    const auto chunked = run("/chunked");
    CHECK(chunked.status == 201);
    CHECK(chunked.body_discarded);
    CHECK(chunked.body_prefix.size() <= kStatusBodyPrefixBytes);

    // Bodiless statuses: empty prefix, status kept, nothing discarded.
    for (const auto& [path, want] : {std::pair<const char*, int>{"/nocontent", 204},
                                     std::pair<const char*, int>{"/notmodified", 304}}) {
        const auto r = run(path);
        CHECK(r.status == want);
        CHECK(r.body_prefix.empty());
        CHECK_FALSE(r.body_discarded);
    }

    // A non-identity encoding is flagged and no byte of the body is kept.
    const auto br = run("/errbr");
    CHECK(br.status == 500);
    CHECK_FALSE(br.body_identity_encoded);
    CHECK(br.body_prefix.empty());

    // post_status_only is unchanged by the sibling: same status for the same exchange.
    httplib::Client c("127.0.0.1", lb.port);
    harden_outbound_client(c, OutboundBodyCap::StatusOnly);
    CHECK(post_status_only(c, "/errbody", {}, "x", "application/json").status == 500);
}
