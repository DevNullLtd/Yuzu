/// @file outbound_token.cpp
/// Access tokens for OAuth 2.0 client credentials connections. See outbound_token.hpp for the
/// rules; this file holds the request builder, the answer parser, the classification of a token
/// call and the per-connection cache with its single-flight fetch.

#include "outbound_token.hpp"

#include <yuzu/metrics.hpp>
#include <yuzu/secure_zero.hpp>

#include <algorithm>
#include <atomic>
#include <string>
#include <utility>

#include "outbound_credential_injection.hpp"
#include "outbound_registry.hpp"
#include "outbound_render.hpp"
#include "outbound_retry_after.hpp"
#include "outbound_send_outcome.hpp"
#include "outbound_strict_json.hpp"

namespace yuzu::server::outbound {
namespace {

using SteadyClock = std::chrono::steady_clock;
using namespace std::chrono_literals;

constexpr const char* kFetchesMetric = "yuzu_server_outbound_token_fetches_total";
constexpr const char* kCacheMetric = "yuzu_server_outbound_token_cache_total";
constexpr const char* kRejectionsMetric = "yuzu_server_outbound_token_rejections_total";
constexpr const char* kCachedMetric = "yuzu_server_outbound_tokens_cached";

constexpr std::string_view kFetchResults[] = {"ok", "refused", "unavailable", "invalid_response"};
constexpr std::string_view kCacheResults[] = {"hit", "miss", "joined"};
constexpr std::string_view kRejectActions[] = {"refresh", "hold"};

constexpr std::string_view kGrantBody = "grant_type=client_credentials";

/// RFC 3986 unreserved bytes: A-Z a-z 0-9 - . _ ~
[[nodiscard]] constexpr bool unreserved(unsigned char c) noexcept {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
           c == '.' || c == '_' || c == '~';
}

[[nodiscard]] std::string_view as_text(std::span<const std::uint8_t> bytes) noexcept {
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

[[nodiscard]] bool all_unreserved(std::span<const std::uint8_t> bytes) noexcept {
    return std::ranges::all_of(bytes, [](std::uint8_t b) { return unreserved(b); });
}

/// The most bytes `s` can take percent-encoded.
[[nodiscard]] constexpr std::size_t encoded_bound(std::size_t n) noexcept {
    return n * 3;
}

/// Appends `s` percent-encoded (unreserved bytes as they are, every other byte as %HH in upper
/// case; the space is %20, never '+') to `out`. It appends in place, never through a temporary
/// string, because `out` may carry the client secret; `out` is reserved by the caller, so no
/// reallocation copies a secret.
void append_encoded(std::string& out, std::string_view s) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    for (const char ch : s) {
        const auto c = static_cast<unsigned char>(ch);
        if (unreserved(c)) {
            out.push_back(ch);
        } else {
            out.push_back('%');
            out.push_back(kHex[c >> 4]);
            out.push_back(kHex[c & 0x0F]);
        }
    }
}

/// Zeroes what a token request holds that may carry a client secret: the body and every header
/// value. Runs on every path out of the code that built or sent the request.
class RequestWipe {
public:
    explicit RequestWipe(PreparedRequest& r) noexcept : r_(r) {}
    ~RequestWipe() {
        ::yuzu::secure_zero(r_.body);
        for (auto& h : r_.headers)
            ::yuzu::secure_zero(h.second);
    }
    RequestWipe(const RequestWipe&) = delete;
    RequestWipe& operator=(const RequestWipe&) = delete;
    RequestWipe(RequestWipe&&) = delete;
    RequestWipe& operator=(RequestWipe&&) = delete;

private:
    PreparedRequest& r_;
};

/// Zeroes a string when it goes out of scope.
class StringWipe {
public:
    explicit StringWipe(std::string& s) noexcept : s_(s) {}
    ~StringWipe() { ::yuzu::secure_zero(s_); }
    StringWipe(const StringWipe&) = delete;
    StringWipe& operator=(const StringWipe&) = delete;
    StringWipe(StringWipe&&) = delete;
    StringWipe& operator=(StringWipe&&) = delete;

private:
    std::string& s_;
};

/// Zeroes every string of a parsed JSON tree when it goes out of scope.
class TreeWipe {
public:
    explicit TreeWipe(nlohmann::json& tree) noexcept : tree_(tree) {}
    ~TreeWipe() { zero_strings(tree_); }
    TreeWipe(const TreeWipe&) = delete;
    TreeWipe& operator=(const TreeWipe&) = delete;
    TreeWipe(TreeWipe&&) = delete;
    TreeWipe& operator=(TreeWipe&&) = delete;

private:
    nlohmann::json& tree_;
};

[[nodiscard]] std::string_view status_class_of(int status) noexcept {
    if (status >= 200 && status < 300)
        return "2xx";
    if (status >= 300 && status < 400)
        return "3xx";
    if (status >= 400 && status < 500)
        return "4xx";
    if (status >= 500 && status < 600)
        return "5xx";
    return "none";
}

[[nodiscard]] std::string_view fetch_result_of(TokenFaultKind kind) noexcept {
    switch (kind) {
    case TokenFaultKind::Refused:
        return "refused";
    case TokenFaultKind::InvalidResponse:
        return "invalid_response";
    case TokenFaultKind::Credential:
    case TokenFaultKind::Unavailable:
    case TokenFaultKind::ClientKeyUnavailable:
    case TokenFaultKind::ClientCertificateExpired:
    case TokenFaultKind::kCount:
        break;
    }
    return "unavailable";
}

/// A fault made here, before any call: it has no wait and is not remembered, so the next caller
/// asks again (and reads the sealed credential or the key file afresh).
[[nodiscard]] constexpr bool is_local_fault(TokenFaultKind kind) noexcept {
    return kind == TokenFaultKind::Credential || kind == TokenFaultKind::ClientKeyUnavailable ||
           kind == TokenFaultKind::ClientCertificateExpired;
}

[[nodiscard]] std::uint64_t next_generation() noexcept {
    static std::atomic<std::uint64_t> counter{0};
    return counter.fetch_add(1, std::memory_order_relaxed) + 1;
}

[[nodiscard]] std::string token_url(std::string_view scheme, const OAuthSettings& oauth) {
    std::string url;
    url.reserve(scheme.size() + 3 + oauth.token_host.size() + 2 + 6 + oauth.token_path.size());
    url.append(scheme);
    url.append("://");
    if (oauth.token_host.find(':') != std::string::npos) {
        url.push_back('[');
        url.append(oauth.token_host);
        url.push_back(']');
    } else {
        url.append(oauth.token_host);
    }
    url.push_back(':');
    url.append(std::to_string(oauth.token_port));
    url.append(oauth.token_path);
    return url;
}

} // namespace

std::optional<PreparedRequest> build_token_request(const OAuthSettings& oauth,
                                                   std::string_view url_scheme,
                                                   const DestinationPolicy& policy,
                                                   std::span<const std::uint8_t> client_id,
                                                   std::span<const std::uint8_t> client_secret) {
    if (client_id.size() > kMaxCredentialUserBytes ||
        client_secret.size() > kMaxCredentialSecretBytes)
        return std::nullopt;
    if (!visible_ascii_secret(client_id) || !visible_ascii_secret(client_secret))
        return std::nullopt;
    if (std::ranges::find(client_id, static_cast<std::uint8_t>(':')) != client_id.end())
        return std::nullopt;
    const bool basic = oauth.client_auth == OAuthClientAuth::Basic;
    if (basic && !(all_unreserved(client_id) && all_unreserved(client_secret)))
        return std::nullopt;

    PreparedRequest request{.url = token_url(url_scheme, oauth),
                            .method = "POST",
                            .headers = {},
                            .body = {},
                            .content_type = "application/x-www-form-urlencoded",
                            .policy = policy,
                            .tls = std::nullopt};
    const RequestWipe wipe{request};
    request.headers.emplace_back("Accept", "application/json");
    if (basic) {
        if (!inject_credential(request, AuthInjection{AuthScheme::Basic, {}},
                               CredentialView{client_id, client_secret}))
            return std::nullopt;
    }

    std::size_t bound = kGrantBody.size();
    if (!oauth.scope.empty())
        bound += 7 + encoded_bound(oauth.scope.size());
    if (!basic)
        bound += 11 + encoded_bound(client_id.size()) + 15 + encoded_bound(client_secret.size());
    for (const auto& f : oauth.extra)
        bound += 2 + encoded_bound(f.name.size()) + encoded_bound(f.value.size());
    request.body.reserve(bound);
    request.body.append(kGrantBody);
    if (!oauth.scope.empty()) {
        request.body.append("&scope=");
        append_encoded(request.body, oauth.scope);
    }
    if (!basic) {
        request.body.append("&client_id=");
        append_encoded(request.body, as_text(client_id));
        request.body.append("&client_secret=");
        append_encoded(request.body, as_text(client_secret));
    }
    for (const auto& f : oauth.extra) {
        request.body.push_back('&');
        append_encoded(request.body, f.name);
        request.body.push_back('=');
        append_encoded(request.body, f.value);
    }

    // Success: the request leaves with its secret-bearing strings; the caller zeroes them.
    return std::optional<PreparedRequest>{std::move(request)};
}

std::expected<ParsedToken, TokenParseFault> parse_token_response(std::string_view body) {
    if (body.size() > kMaxTokenResponseBytes)
        return std::unexpected(TokenParseFault::TooLarge);
    auto doc = parse_strict(body, kMaxTokenResponseBytes);
    if (!doc)
        return std::unexpected(TokenParseFault::NotJson);
    // The tree holds its own copy of the token, and any other string the answer carried: every
    // string of it is zeroed on every path out of here, the return of a token included (the token
    // is copied into its own buffer before this guard runs).
    const TreeWipe wipe_tree{*doc};
    if (!doc->is_object())
        return std::unexpected(TokenParseFault::NotObject);

    const auto token_at = doc->find("access_token");
    if (token_at == doc->end())
        return std::unexpected(TokenParseFault::NoAccessToken);
    if (!token_at->is_string())
        return std::unexpected(TokenParseFault::BadAccessToken);
    const std::string& text = token_at->get_ref<const std::string&>();
    const std::span<const std::uint8_t> token_bytes{
        reinterpret_cast<const std::uint8_t*>(text.data()), text.size()};
    if (text.size() > kMaxAccessTokenBytes || !visible_ascii_secret(token_bytes))
        return std::unexpected(TokenParseFault::BadAccessToken);

    const auto type_at = doc->find("token_type");
    if (type_at == doc->end() || !type_at->is_string() ||
        !detail::ascii_iequals(type_at->get_ref<const std::string&>(), "bearer"))
        return std::unexpected(TokenParseFault::BadTokenType);

    std::chrono::seconds lifetime = kDefaultTokenLifetime;
    if (const auto expires_at = doc->find("expires_in"); expires_at != doc->end()) {
        std::uint64_t seconds = 0;
        if (expires_at->is_number_unsigned()) {
            seconds = expires_at->get<std::uint64_t>();
        } else if (expires_at->is_number_integer()) {
            const auto signed_seconds = expires_at->get<std::int64_t>();
            if (signed_seconds < 0)
                return std::unexpected(TokenParseFault::BadExpiresIn);
            seconds = static_cast<std::uint64_t>(signed_seconds);
        } else {
            return std::unexpected(TokenParseFault::BadExpiresIn);
        }
        if (seconds < 1 || seconds > static_cast<std::uint64_t>(kMaxTokenLifetime.count()))
            return std::unexpected(TokenParseFault::BadExpiresIn);
        lifetime = std::chrono::seconds{static_cast<std::int64_t>(seconds)};
    }
    return ParsedToken{SecureBuffer{token_bytes}, lifetime};
}

TokenCall call_token_endpoint(OutboundTransport& transport, const OAuthSettings& oauth,
                              std::string_view url_scheme, const DestinationPolicy& policy,
                              const std::optional<TlsSettings>& tls,
                              const OpenedCredential& credential,
                              std::chrono::milliseconds deadline,
                              const ClientIdentityPtr& identity) {
    TokenCall out;
    auto request =
        build_token_request(oauth, url_scheme, policy, credential.user(), credential.secret());
    if (!request) {
        // The stored credential cannot be sent under the connection's client authentication: no
        // call is made, and the operator has to change the credential or the style.
        out.kind = TokenFaultKind::Refused;
        return out;
    }
    const RequestWipe wipe_request{*request};
    request->client_identity = identity;
    request->tls = tls;
    SendResult sent = transport.send(*request, Deadline{SteadyClock::now() + deadline});
    const StringWipe wipe_body{sent.core.response_body};

    const SendCore& core = sent.core;
    out.note = TokenFetchNote{"unavailable", status_class_of(core.status)};
    const auto fail = [&out](TokenFaultKind kind) {
        out.kind = kind;
        out.note->result = fetch_result_of(kind);
    };
    if (core.outcome != SendOutcome::Definite) {
        fail(TokenFaultKind::Unavailable);
        return out;
    }
    const int status = core.status;
    if (status == 200) {
        // The transport reports an encoded 200 (and one over its size cap) as EffectAssumed, which
        // is counted `unavailable` above, so this check is a second guard.
        if (core.body_not_identity) {
            fail(TokenFaultKind::InvalidResponse);
            return out;
        }
        auto parsed = parse_token_response(core.response_body);
        if (!parsed) {
            fail(TokenFaultKind::InvalidResponse);
            return out;
        }
        out.token = std::move(*parsed);
        out.note->result = "ok";
        return out;
    }
    if (status == 408 || status == 425 || status == 429 || (status >= 500 && status <= 599)) {
        fail(TokenFaultKind::Unavailable);
        const auto wall = std::chrono::system_clock::now();
        out.retry_after =
            read_throttle(ThrottleSource::RetryAfter, HeaderView{core.response_headers},
                          EvalContext{wall, wall + kRetryAfterHorizonCap});
        return out;
    }
    if (status >= 400 && status <= 499) {
        fail(TokenFaultKind::Refused);
        return out;
    }
    fail(TokenFaultKind::InvalidResponse);
    return out;
}

std::expected<ClientIdentityPtr, ClientIdentityFault>
load_client_identity(const ClientIdentitySource* source, const std::optional<TlsSettings>& tls) {
    if (!tls || !tls->has_client_certificate())
        return ClientIdentityPtr{};
    if (source == nullptr)
        return std::unexpected(ClientIdentityFault::KeyUnavailable);
    return source->load(*tls);
}

std::expected<ClientIdentityPtr, ClientIdentityFault>
load_token_identity(const ClientIdentitySource* source, const ConnectionSpec& spec) {
    return load_client_identity(source, token_endpoint_tls(spec));
}

std::string token_fetch_audit_detail(std::int64_t connection_id, const TokenFetchNote& note) {
    std::string out = "connection=";
    out += std::to_string(connection_id);
    out += " result=";
    out.append(note.result);
    out += " status_class=";
    out.append(note.status_class);
    return out;
}

// --- the source --------------------------------------------------------------------------------

/// What one call to the token endpoint (or the work before it) came to.
struct OAuthTokenSource::Fetched {
    std::optional<ParsedToken> token;
    TokenFaultKind kind = TokenFaultKind::Unavailable;
    ConnectionError credential_error = ConnectionError::kCount;
    std::optional<RetryAfter> retry_after;
    std::optional<TokenFetchNote> note; ///< set when an HTTP call was made
    Clock::time_point fetched_at{};
};

/// Ends a fetch that left by an exception, from the moment the entry is marked fetching (so also
/// when a metric update before the call throws): the entry stops fetching, its waiters are woken
/// and the next caller is told to wait kTokenWaitFault. `done()` disarms it.
class OAuthTokenSource::FetchGuard {
public:
    FetchGuard(OAuthTokenSource& source, std::unique_lock<std::mutex>& lock, std::int64_t id,
               std::uint64_t fetch_id) noexcept
        : source_(source), lock_(lock), id_(id), fetch_id_(fetch_id) {}
    FetchGuard(const FetchGuard&) = delete;
    FetchGuard& operator=(const FetchGuard&) = delete;
    FetchGuard(FetchGuard&&) = delete;
    FetchGuard& operator=(FetchGuard&&) = delete;
    ~FetchGuard() {
        if (done_)
            return;
        try {
            if (!lock_.owns_lock())
                lock_.lock();
            const auto it = source_.entries_.find(id_);
            if (it != source_.entries_.end() && it->second.fetch_id == fetch_id_) {
                Entry& e = it->second;
                e.fetching = false;
                e.completed_id = fetch_id_;
                e.token.wipe();
                e.last_fault = TokenFault{TokenFaultKind::Unavailable, ConnectionError::kCount,
                                          kTokenWaitFault, std::nullopt};
                e.not_before = source_.now_() + kTokenWaitFault;
            }
            source_.cv_.notify_all();
            source_.publish_locked();
        } catch (...) {
            // A destructor must not throw. The waiters are woken before the gauge is published,
            // so a throwing publish does not leave them waiting; if the lock itself cannot be
            // taken they time out on their own.
        }
    }
    void done() noexcept { done_ = true; }

private:
    OAuthTokenSource& source_;
    std::unique_lock<std::mutex>& lock_;
    std::int64_t id_;
    std::uint64_t fetch_id_;
    bool done_ = false;
};

OAuthTokenSource::OAuthTokenSource(Config config) : cfg_(std::move(config)) {}

OAuthTokenSource::~OAuthTokenSource() {
    std::lock_guard lock(mu_);
    entries_.clear();
}

OAuthTokenSource::Clock::time_point OAuthTokenSource::now_() const {
    return cfg_.now ? cfg_.now() : Clock::now();
}

void OAuthTokenSource::count(const char* metric, const char* label_key, const char* label) {
    if (cfg_.metrics != nullptr)
        cfg_.metrics->counter(metric, {{label_key, label}}).increment();
}

void OAuthTokenSource::publish_locked() {
    if (cfg_.metrics == nullptr)
        return;
    const auto held =
        std::ranges::count_if(entries_, [](const auto& kv) { return !kv.second.token.empty(); });
    cfg_.metrics->gauge(kCachedMetric).set(static_cast<double>(held));
}

void OAuthTokenSource::seed_metrics() {
    auto* m = cfg_.metrics;
    if (m == nullptr)
        return;
    m->describe(kFetchesMetric,
                "Outbound OAuth token endpoint calls by result: ok, refused, unavailable or "
                "invalid_response",
                "counter");
    m->describe(kCacheMetric,
                "Outbound OAuth token requests by cache result: hit, miss, or joined (took "
                "another caller's fetch)",
                "counter");
    m->describe(kRejectionsMetric,
                "Outbound OAuth tokens refused by a resource, by action: refresh or hold",
                "counter");
    m->describe(kCachedMetric, "Outbound OAuth access tokens held in memory now", "gauge");
    for (const auto r : kFetchResults)
        m->counter(kFetchesMetric, {{"result", std::string{r}}});
    for (const auto r : kCacheResults)
        m->counter(kCacheMetric, {{"result", std::string{r}}});
    for (const auto a : kRejectActions)
        m->counter(kRejectionsMetric, {{"action", std::string{a}}});
    m->gauge(kCachedMetric);
}

bool OAuthTokenSource::make_room_locked(Clock::time_point now) {
    for (auto it = entries_.begin(); it != entries_.end();) {
        const Entry& e = it->second;
        const bool stale = e.token.empty() || now >= e.usable_until;
        if (!e.fetching && stale && e.not_before <= now)
            it = entries_.erase(it);
        else
            ++it;
    }
    if (entries_.size() < kMaxConnections)
        return true;
    auto oldest = entries_.end();
    for (auto it = entries_.begin(); it != entries_.end(); ++it) {
        if (it->second.fetching)
            continue;
        if (oldest == entries_.end() || it->second.usable_until < oldest->second.usable_until)
            oldest = it;
    }
    if (oldest == entries_.end())
        return false;
    entries_.erase(oldest);
    return true;
}

TokenFault OAuthTokenSource::stored_fault_locked(const Entry& entry, Clock::time_point now) const {
    TokenFault fault = *entry.last_fault;
    fault.fetch.reset();
    if (!is_local_fault(fault.kind)) {
        const auto left = entry.not_before - now;
        auto secs = std::chrono::duration_cast<std::chrono::seconds>(left);
        if (secs < left)
            secs += 1s;
        fault.retry_in = std::max(secs, std::chrono::seconds{1});
    }
    return fault;
}

OAuthTokenSource::Fetched OAuthTokenSource::fetch(const Connection& snapshot) {
    Fetched out;
    if (!cfg_.open) {
        out.kind = TokenFaultKind::Credential;
        out.credential_error = ConnectionError::CredentialUnavailable;
        return out;
    }
    auto opened = cfg_.open(snapshot);
    if (!opened) {
        out.kind = TokenFaultKind::Credential;
        out.credential_error = opened.error();
        return out;
    }
    const DestinationPolicy policy =
        cfg_.policy.has_value() ? *cfg_.policy : snapshot.destination_policy();
    // The key is read for this call alone; a fault ends it with no call and no fetch note.
    const auto identity = load_token_identity(cfg_.client_identities, snapshot.spec);
    if (!identity) {
        out.kind = identity.error() == ClientIdentityFault::CertificateExpired
                       ? TokenFaultKind::ClientCertificateExpired
                       : TokenFaultKind::ClientKeyUnavailable;
        return out;
    }
    out.fetched_at = now_();
    TokenCall call =
        call_token_endpoint(cfg_.transport, snapshot.spec.oauth, cfg_.url_scheme, policy,
                            token_endpoint_tls(snapshot.spec), *opened, cfg_.fetch_deadline,
                            *identity);
    out.token = std::move(call.token);
    out.kind = call.kind;
    out.retry_after = call.retry_after;
    out.note = call.note;
    return out;
}

std::expected<TokenLease, TokenFault> OAuthTokenSource::acquire(const Connection& snapshot) {
    if (snapshot.spec.auth != AuthScheme::OAuth2ClientCredentials)
        return std::unexpected(TokenFault{TokenFaultKind::Credential,
                                          ConnectionError::CredentialMismatch, 0s, std::nullopt});
    const std::string fingerprint = oauth_fingerprint(snapshot);
    const std::int64_t id = snapshot.id;
    const auto give_up = SteadyClock::now() + cfg_.wait_timeout;

    std::unique_lock lock(mu_);
    std::uint64_t waited_for = 0;
    for (;;) {
        const auto t = now_();
        auto it = entries_.find(id);
        if (it != entries_.end() && !it->second.fetching && it->second.fingerprint != fingerprint) {
            entries_.erase(it);
            it = entries_.end();
            publish_locked();
        }
        if (it != entries_.end()) {
            Entry& e = it->second;
            if (e.fetching) {
                if (SteadyClock::now() >= give_up)
                    return std::unexpected(TokenFault{TokenFaultKind::Unavailable,
                                                      ConnectionError::kCount, kTokenWaitFault,
                                                      std::nullopt});
                if (waited_for == 0)
                    waited_for = e.fetch_id;
                cv_.wait_until(lock, give_up);
                continue;
            }
            if (waited_for != 0 && e.completed_id == waited_for) {
                count(kCacheMetric, "result", "joined");
                if (!e.last_fault)
                    return make_lease(e, std::nullopt);
                return std::unexpected(stored_fault_locked(e, t));
            }
            if (!e.token.empty() && t < e.usable_until) {
                count(kCacheMetric, "result", "hit");
                return make_lease(e, std::nullopt);
            }
            if (e.last_fault && e.not_before > t)
                return std::unexpected(stored_fault_locked(e, t));
        }

        // A miss: this caller fetches.
        if (it == entries_.end()) {
            if (entries_.size() >= kMaxConnections && !make_room_locked(t))
                return std::unexpected(TokenFault{TokenFaultKind::Unavailable,
                                                  ConnectionError::kCount, kTokenWaitFault,
                                                  std::nullopt});
            it = entries_.try_emplace(id).first;
        }
        Entry& entry = it->second;
        entry.fingerprint = fingerprint;
        entry.token.wipe();
        entry.proven = false;
        entry.fetching = true;
        entry.fetch_id = ++next_fetch_id_;
        const std::uint64_t fetch_id = entry.fetch_id;
        // Armed before anything else can throw, so an exception from the metrics below resets
        // the entry like one from the call.
        FetchGuard guard{*this, lock, id, fetch_id};
        count(kCacheMetric, "result", "miss");
        publish_locked();

        lock.unlock();
        Fetched fetched = fetch(snapshot);
        lock.lock();

        if (fetched.note)
            count(kFetchesMetric, "result", std::string{fetched.note->result}.c_str());
        const auto cur = entries_.find(id);
        Entry* mine =
            (cur != entries_.end() && cur->second.fetch_id == fetch_id) ? &cur->second : nullptr;
        if (fetched.token) {
            SecureBuffer copy{fetched.token->token.span()};
            const std::uint64_t generation = next_generation();
            if (mine != nullptr) {
                const auto lifetime = fetched.token->lifetime;
                mine->token = std::move(fetched.token->token);
                mine->usable_until = fetched.fetched_at +
                                     std::chrono::duration_cast<Clock::duration>(lifetime) -
                                     token_margin(lifetime);
                mine->generation = generation;
                mine->proven = false;
                mine->fetching = false;
                mine->completed_id = fetch_id;
                mine->failures = 0;
                mine->last_fault.reset();
                mine->not_before = {};
            }
            guard.done();
            cv_.notify_all();
            publish_locked();
            return TokenLease{std::move(copy), generation, fetched.note};
        }

        TokenFault fault{fetched.kind, fetched.credential_error, 0s, fetched.note};
        const int failures = mine != nullptr ? mine->failures + 1 : 1;
        if (fault.kind == TokenFaultKind::Refused)
            fault.retry_in = kAuthHold;
        else if (!is_local_fault(fault.kind))
            fault.retry_in = next_delay(failures, fetched.retry_after, cfg_.jitter).seconds;
        if (mine != nullptr) {
            mine->fetching = false;
            mine->completed_id = fetch_id;
            mine->last_fault = fault;
            mine->last_fault->fetch.reset();
            if (!is_local_fault(fault.kind)) {
                mine->failures = failures;
                mine->not_before = now_() + fault.retry_in;
            } else {
                mine->not_before = {};
            }
        }
        guard.done();
        cv_.notify_all();
        publish_locked();
        return std::unexpected(fault);
    }
}

RejectAction OAuthTokenSource::report_rejected(std::int64_t connection_id,
                                               std::uint64_t generation) {
    std::lock_guard lock(mu_);
    RejectAction action = RejectAction::Hold;
    const auto it = entries_.find(connection_id);
    if (it != entries_.end() && !it->second.fetching && !it->second.token.empty() &&
        it->second.generation == generation) {
        if (it->second.proven)
            action = RejectAction::Refresh;
        entries_.erase(it);
        publish_locked();
    }
    count(kRejectionsMetric, "action", action == RejectAction::Refresh ? "refresh" : "hold");
    return action;
}

void OAuthTokenSource::report_accepted(std::int64_t connection_id, std::uint64_t generation) {
    std::lock_guard lock(mu_);
    const auto it = entries_.find(connection_id);
    if (it != entries_.end() && !it->second.fetching && it->second.generation == generation &&
        !it->second.token.empty())
        it->second.proven = true;
}

void OAuthTokenSource::forget(std::int64_t connection_id) {
    {
        std::lock_guard lock(mu_);
        entries_.erase(connection_id);
        publish_locked();
    }
    cv_.notify_all();
}

TokenLease OAuthTokenSource::make_lease(const Entry& entry, std::optional<TokenFetchNote> note) {
    return TokenLease{SecureBuffer{entry.token.span()}, entry.generation, note};
}

std::size_t OAuthTokenSource::cached() const {
    std::lock_guard lock(mu_);
    return static_cast<std::size_t>(
        std::ranges::count_if(entries_, [](const auto& kv) { return !kv.second.token.empty(); }));
}

} // namespace yuzu::server::outbound
