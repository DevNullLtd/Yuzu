#pragma once

/// @file outbound_http_client.hpp
/// The ONE place an outbound httplib client of the server is given its response policy (#8209).
/// Every `httplib::Client` / `SSLClient` / `ClientImpl` the server constructs is passed to
/// `harden_outbound_client` right after construction, before any request. EXTEND this, never set
/// the three knobs below at a call site (`tests/test_server_http_no_decompress_lexical.py` bans
/// `set_decompress(`, `set_default_headers(` and a client `set_payload_max_length(` everywhere else
/// in server/core/src, and requires the call for every construction).
///
/// POLICY.
///  - The client never decodes a response (`set_decompress(false)`). This build compiles
///    `CPPHTTPLIB_BROTLI_SUPPORT`; a peer chooses the encoding whatever the request said, so the
///    decoder would otherwise run on bytes from an operator-named peer.
///  - Every request carries `Accept-Encoding: identity`. httplib adds `Accept-Encoding: br` itself
///    when the header is absent, and `set_decompress(false)` does not stop that.
///  - The response body is bounded by a CLOSED set of caps (`OutboundBodyCap`). The cap is a
///    strong enum so a zero (httplib reads 0 as unbounded) or a bare literal cannot be passed.
///    An over-cap response makes the request fail: the Result is falsy (`Error::Read`) and carries
///    no Response. A caller that needs the status of such an answer uses `post_status_only`, which
///    captures the status from the response head before the body is read, or
///    `post_status_with_body_prefix` when it also wants the first bytes of the body as diagnostic
///    text (the ClickHouse sink): the prefix is bounded, and the cap still bounds the exchange
///    because `harden_outbound_client` set it. A client that was not hardened and is given a
///    receiver is unbounded: the helper never replaces `harden_outbound_client`.
///  - A consumer that READS the body calls `response_is_identity_encoded` before any use of the
///    body, on every status (a non-200 branch included), and refuses a response that is not. A
///    status-only consumer never reads the body and needs no check.
///
/// Pure: no I/O, no store or wire types.

#include <httplib.h>

#include <algorithm>
#include <cstddef>
#include <concepts>
#include <string>
#include <string_view>

namespace yuzu::server {

/// Response body caps, a CLOSED set. A new value is a reviewed addition here, never a literal at a
/// call site.
enum class OutboundBodyCap : std::size_t {
    /// Sites that read only the status (webhook / offload delivery, analytics ack, health-check).
    StatusOnly = 1024 * 1024,
    /// A token endpoint, OIDC discovery or JWKS: small JSON documents.
    Token = 256 * 1024,
    /// One Microsoft Graph page (`$top=999`).
    Graph = 16 * 1024 * 1024,
    /// One NVD 2.0 page (2000 CVEs). Equal to httplib's own default, kept as an explicit name.
    NvdPage = 100 * 1024 * 1024,
};

template <typename C>
concept OutboundHttpClient = std::same_as<C, httplib::Client> ||
                             std::same_as<C, httplib::ClientImpl> ||
                             std::same_as<C, httplib::SSLClient>;

/// `httplib::Client` wraps a `ClientImpl` rather than deriving from it, so one function cannot take
/// a `ClientImpl&`; the three types are the closed set the server constructs.
template <OutboundHttpClient C>
void harden_outbound_client(C& client, OutboundBodyCap cap) {
    client.set_decompress(false);
    client.set_default_headers({{"Accept-Encoding", "identity"}});
    client.set_payload_max_length(static_cast<std::size_t>(cap));
}

/// What a status-only POST learned. `status` is the HTTP status from the response head (0 when no
/// head arrived); `error` is httplib's error for the exchange; `body_discarded` is true when a head
/// arrived but the exchange then failed (the body was over the cap, or the read broke after the head).
struct StatusOnlyOutcome {
    int status = 0;
    httplib::Error error = httplib::Error::Success;
    bool body_discarded = false;
};

/// POST for a caller that uses only the status. The status is captured by a `response_handler`
/// that runs when the head has been read, before the body, and always returns true, so an answer
/// whose body exceeds the client's cap (Content-Length or chunked) still yields its status. A
/// discarding ContentReceiver does NOT achieve this: the cap still aborts the exchange. The wire
/// request is the one `Client::Post(path, headers, body, content_type)` sends.
template <OutboundHttpClient C>
[[nodiscard]] StatusOnlyOutcome post_status_only(C& client, const std::string& path,
                                                 const httplib::Headers& headers,
                                                 const std::string& body,
                                                 const std::string& content_type) {
    StatusOnlyOutcome out;
    httplib::Request req;
    req.method = "POST";
    req.path = path;
    req.headers = headers;
    req.body = body;
    if (!content_type.empty())
        req.set_header("Content-Type", content_type);
    req.response_handler = [&out](const httplib::Response& r) {
        out.status = r.status;
        return true;
    };
    const auto result = client.send(req);
    out.error = result.error();
    // httplib skips the response_handler for a 204 (no body block), so a successful Result carries
    // the status that the handler never saw.
    if (result)
        out.status = result->status;
    out.body_discarded = !result && out.status != 0;
    return out;
}

[[nodiscard]] inline bool response_is_identity_encoded(const httplib::Response& res); // below

/// How many leading body bytes `post_status_with_body_prefix` keeps.
inline constexpr std::size_t kStatusBodyPrefixBytes = 512;

/// `StatusOnlyOutcome` plus a bounded prefix of the response body, for a caller that logs the
/// peer's own diagnostic text on a failure. `body_prefix` holds at most `kStatusBodyPrefixBytes`
/// raw bytes (a log caller escapes them) and is empty when the answer has no body (a 204, a 304) or
/// when the body was not identity-encoded; `body_identity_encoded` is false for a response whose
/// `Content-Encoding` is not identity, and then no byte of the body is kept.
struct StatusBodyPrefixOutcome : StatusOnlyOutcome {
    std::string body_prefix;
    bool body_identity_encoded = true;
};

/// Sibling of `post_status_only` (which is unchanged): the same request and the same status
/// capture, plus a content receiver that keeps the first `kStatusBodyPrefixBytes` bytes and always
/// returns true, so the receiver never aborts the exchange itself. The exchange is bounded by the
/// client's `payload_max_length` (`harden_outbound_client`); an over-cap answer yields its status
/// and `body_discarded`, with whatever prefix arrived before the cap.
template <OutboundHttpClient C>
[[nodiscard]] StatusBodyPrefixOutcome
post_status_with_body_prefix(C& client, const std::string& path, const httplib::Headers& headers,
                             const std::string& body, const std::string& content_type) {
    StatusBodyPrefixOutcome out;
    httplib::Request req;
    req.method = "POST";
    req.path = path;
    req.headers = headers;
    req.body = body;
    if (!content_type.empty())
        req.set_header("Content-Type", content_type);
    req.response_handler = [&out](const httplib::Response& r) {
        out.status = r.status;
        out.body_identity_encoded = response_is_identity_encoded(r);
        return true;
    };
    req.content_receiver = [&out](const char* data, std::size_t len, std::size_t /*offset*/,
                                  std::size_t /*total*/) {
        if (out.body_identity_encoded && out.body_prefix.size() < kStatusBodyPrefixBytes)
            out.body_prefix.append(data, std::min(len, kStatusBodyPrefixBytes - out.body_prefix.size()));
        return true;
    };
    const auto result = client.send(req);
    out.error = result.error();
    if (result)
        out.status = result->status;
    out.body_discarded = !result && out.status != 0;
    return out;
}

namespace detail {
[[nodiscard]] inline bool is_identity_token(std::string_view t) {
    while (!t.empty() && (t.front() == ' ' || t.front() == '\t'))
        t.remove_prefix(1);
    while (!t.empty() && (t.back() == ' ' || t.back() == '\t'))
        t.remove_suffix(1);
    if (t.size() != 8)
        return t.empty(); // an empty list element names no encoding
    constexpr std::string_view kIdentity = "identity";
    for (std::size_t i = 0; i < kIdentity.size(); ++i) {
        const char c = t[i] >= 'A' && t[i] <= 'Z' ? static_cast<char>(t[i] - 'A' + 'a') : t[i];
        if (c != kIdentity[i])
            return false;
    }
    return true;
}
} // namespace detail

/// True when the response carries no `Content-Encoding`, or every token of every
/// `Content-Encoding` line is `identity` (case-insensitive). Reads ALL header lines.
[[nodiscard]] inline bool response_is_identity_encoded(const httplib::Response& res) {
    const auto range = res.headers.equal_range("Content-Encoding");
    for (auto it = range.first; it != range.second; ++it) {
        std::string_view v = it->second;
        while (true) {
            const auto comma = v.find(',');
            if (!detail::is_identity_token(v.substr(0, comma)))
                return false;
            if (comma == std::string_view::npos)
                break;
            v.remove_prefix(comma + 1);
        }
    }
    return true;
}

} // namespace yuzu::server
