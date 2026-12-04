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

    // One byte over: the request fails, the Result is falsy and no status is available. The
    // status-only delivery sites (webhook, offload) record this as `connection_failed` and say
    // "no usable response ... over the cap" in the log; a 1 MiB ack is not a real receiver.
    httplib::Client cli2("127.0.0.1", lb.port);
    harden_outbound_client(cli2, OutboundBodyCap::StatusOnly);
    auto big = cli2.Get("/big");
    CHECK_FALSE(static_cast<bool>(big));
    CHECK(big.error() != httplib::Error::Success);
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
