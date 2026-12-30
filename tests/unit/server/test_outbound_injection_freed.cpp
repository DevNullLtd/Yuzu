/**
 * test_outbound_injection_freed.cpp -- PR 1.1c-2 (outbound REST engine): what inject_credential()
 * of outbound_credential_injection.hpp leaves in heap blocks it frees. The file comment of that
 * header says the credential reaches two temporaries, each sized before it is filled, and that the
 * bytes of both are zeroed. A fill that makes a third string (the iterator-pair overloads of
 * std::string::append and assign do) or that outgrows a reserved block leaves a freed block that
 * still holds the credential. Nothing in the shared test binary can see that, and no sanitizer
 * reports a missing zeroing, so this test looks at every block released during the call.
 *
 * WHY THIS IS A SEPARATE EXECUTABLE. It replaces the global operator new/delete. That is
 * process-wide and cannot be scoped to one test, so it does not belong in the multi-thousand-case
 * server binary, and it must be ABSENT (not merely disabled) from sanitizer builds, which own the
 * allocator themselves. The interposer follows test_mcp_bridge_alloc_budget.cpp.
 *
 * WHAT IT OBSERVES. While armed, every operator delete scans the whole block (its usable size,
 * from malloc_usable_size) for each needle and counts the blocks that hold one. The window is the
 * one call to inject_credential. The request is destroyed after the window: the header it holds
 * owns the final value, which the header comment says is the caller's to wipe.
 *
 * THE TOKEN CASES. The same scan looks at the answer parser of outbound_token.hpp and at the one
 * token call (call_token_endpoint). A string the JSON tree holds sits in its own heap block that
 * starts with the string, so those cases ask for a block that STARTS with a needle. The JSON
 * library's own working buffers are a stated limit of the parser and are not looked at here. A
 * request, a response body and every string of an answer are zeroed before they are freed, so a
 * freed block that holds a needle is a copy that was not.
 *
 * THE CA BUNDLE CASE. The reader of a custom CA bundle (outbound_tls.hpp) copies each block it
 * reads into a buffer it wipes when it is done. A block that holds text that is not a certificate
 * (a pasted key, for one) must leave no copy of that text in a freed block, so the case reads a
 * block whose Base64 text is a marker and asks for a block that holds the marker anywhere.
 *
 * WHAT IT DOES NOT OBSERVE. Bytes that sit in a string's small-string buffer (a credential or
 * a final value of 15 characters or fewer in libstdc++) are on the stack or inside the request,
 * not in a freed block; the header comment lists that residual as a known limit. The credentials
 * here are longer, so every copy of them is on the heap. Bytes inside httplib, and the buffers
 * OpenSSL allocates and frees itself while it reads a PEM block, are out of reach here. Linux only
 * (malloc_usable_size from <malloc.h>): the meson entry is guarded the same way.
 */
#include "outbound_credential_injection.hpp"
#include "outbound_strict_json.hpp"
#include "outbound_tls.hpp"
#include "outbound_token.hpp"

#include <catch2/catch_test_macros.hpp>

#include <malloc.h>

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <expected>
#include <initializer_list>
#include <new>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// -- the interposer: counts the freed blocks that hold a needle ---------------------------------
namespace {

struct Needle {
    const char* data = nullptr;
    std::size_t size = 0;
};
constexpr std::size_t kMaxNeedles = 6;

thread_local bool g_armed = false;
thread_local Needle g_needles[kMaxNeedles];
thread_local std::size_t g_needle_count = 0;
thread_local bool g_at_start = false;
thread_local std::size_t g_blocks_with_needle = 0;
thread_local std::size_t g_blocks_freed = 0;

/// Called with the block still intact, before it is handed back to the allocator. Allocates
/// nothing.
void inspect(void* p) noexcept {
    if (!g_armed || p == nullptr)
        return;
    g_armed = false; // no recursion into the scan
    ++g_blocks_freed;
    const std::size_t n = ::malloc_usable_size(p);
    bool hit = false;
    for (std::size_t i = 0; i < g_needle_count && !hit; ++i) {
        if (g_needles[i].size == 0)
            continue;
        if (g_at_start) {
            hit =
                n >= g_needles[i].size && std::memcmp(p, g_needles[i].data, g_needles[i].size) == 0;
        } else {
            hit = ::memmem(p, n, g_needles[i].data, g_needles[i].size) != nullptr;
        }
    }
    if (hit)
        ++g_blocks_with_needle;
    g_armed = true;
}

void* alloc_or_throw(std::size_t n, std::size_t align) {
    for (;;) {
        const std::size_t want = (n == 0 ? 1 : n);
        void* p = nullptr;
        if (align > alignof(std::max_align_t))
            p = std::aligned_alloc(align, (want + align - 1) / align * align);
        else
            p = std::malloc(want);
        if (p != nullptr)
            return p;
        std::new_handler h = std::get_new_handler();
        if (h == nullptr)
            throw std::bad_alloc{};
        h();
    }
}

void* alloc_nothrow(std::size_t n, std::size_t align) noexcept {
    try {
        return alloc_or_throw(n, align);
    } catch (...) {
        return nullptr;
    }
}

void release(void* p) noexcept {
    inspect(p);
    std::free(p);
}

/// Arms the scan for the life of the object: the needles are the byte strings that must not be
/// found in any block freed in the window.
class FreedBlockScan {
public:
    enum class Match : std::uint8_t { Anywhere, AtStart };

    FreedBlockScan(std::initializer_list<std::string_view> needles, Match match = Match::Anywhere) {
        g_at_start = match == Match::AtStart;
        g_needle_count = 0;
        for (const auto n : needles) {
            g_needles[g_needle_count++] = Needle{n.data(), n.size()};
        }
        g_blocks_with_needle = 0;
        g_blocks_freed = 0;
        g_armed = true;
    }
    ~FreedBlockScan() { g_armed = false; }
    FreedBlockScan(const FreedBlockScan&) = delete;
    FreedBlockScan& operator=(const FreedBlockScan&) = delete;
    FreedBlockScan(FreedBlockScan&&) = delete;
    FreedBlockScan& operator=(FreedBlockScan&&) = delete;

    void stop() { g_armed = false; }
    [[nodiscard]] std::size_t blocks_with_needle() const { return g_blocks_with_needle; }
    [[nodiscard]] std::size_t blocks_freed() const { return g_blocks_freed; }
};

} // namespace

void* operator new(std::size_t n) {
    return alloc_or_throw(n, alignof(std::max_align_t));
}
void* operator new[](std::size_t n) {
    return alloc_or_throw(n, alignof(std::max_align_t));
}
void* operator new(std::size_t n, std::align_val_t a) {
    return alloc_or_throw(n, static_cast<std::size_t>(a));
}
void* operator new[](std::size_t n, std::align_val_t a) {
    return alloc_or_throw(n, static_cast<std::size_t>(a));
}
void* operator new(std::size_t n, const std::nothrow_t&) noexcept {
    return alloc_nothrow(n, alignof(std::max_align_t));
}
void* operator new[](std::size_t n, const std::nothrow_t&) noexcept {
    return alloc_nothrow(n, alignof(std::max_align_t));
}
void* operator new(std::size_t n, std::align_val_t a, const std::nothrow_t&) noexcept {
    return alloc_nothrow(n, static_cast<std::size_t>(a));
}
void* operator new[](std::size_t n, std::align_val_t a, const std::nothrow_t&) noexcept {
    return alloc_nothrow(n, static_cast<std::size_t>(a));
}
void operator delete(void* p) noexcept {
    release(p);
}
void operator delete[](void* p) noexcept {
    release(p);
}
void operator delete(void* p, std::size_t) noexcept {
    release(p);
}
void operator delete[](void* p, std::size_t) noexcept {
    release(p);
}
void operator delete(void* p, std::align_val_t) noexcept {
    release(p);
}
void operator delete[](void* p, std::align_val_t) noexcept {
    release(p);
}
void operator delete(void* p, std::size_t, std::align_val_t) noexcept {
    release(p);
}
void operator delete[](void* p, std::size_t, std::align_val_t) noexcept {
    release(p);
}
void operator delete(void* p, const std::nothrow_t&) noexcept {
    release(p);
}
void operator delete[](void* p, const std::nothrow_t&) noexcept {
    release(p);
}
void operator delete(void* p, std::align_val_t, const std::nothrow_t&) noexcept {
    release(p);
}
void operator delete[](void* p, std::align_val_t, const std::nothrow_t&) noexcept {
    release(p);
}

// -- the cases -----------------------------------------------------------------------------------
namespace {

using namespace yuzu::server::outbound;
using Bytes = std::vector<std::uint8_t>;

// Longer than the 15 characters a libstdc++ string holds inline, so every copy is a heap block.
// Visible ASCII only (a Bearer or ApiKey secret must be), no ':' in the user.
constexpr std::string_view kSecret = "s3cret-Value-abcdefghij"; // 23 bytes
constexpr std::string_view kUser = "svc-user-ABCDEFGHIJ";       // 19 bytes

Bytes bytes(std::string_view s) {
    return {s.begin(), s.end()};
}

PreparedRequest request() {
    return PreparedRequest{
        "https://host.example/items", "POST",
        {{"X-Request-Id", "r-1"}},    R"({"a":1})",
        "application/json",           yuzu::server::DestinationPolicy::legacy_delivery()};
}

} // namespace

TEST_CASE("T-FREED the scan sees a credential left in a freed block",
          "[outbound_injection_freed]") {
    // The control for the cases below: the same scan finds the secret in an ordinary string that
    // is destroyed without being zeroed, so a zero count below is a result and not a blind scan.
    std::size_t found = 0;
    {
        FreedBlockScan scan{kSecret};
        { const std::string leaky{kSecret}; }
        scan.stop();
        found = scan.blocks_with_needle();
    }
    CHECK(found == 1);
}

TEST_CASE("T-FREED no freed block holds the credential", "[outbound_injection_freed]") {
    struct Case {
        const char* name;
        AuthScheme scheme;
        std::string_view user;
        std::string_view secret;
        std::string_view header_name;
        std::string_view value_prefix; // a freed block holding this is a regrown final value
    };
    const Case cases[] = {
        {"Bearer", AuthScheme::BearerStatic, "", kSecret, "", "Bearer "},
        {"Basic", AuthScheme::Basic, kUser, kSecret, "", "Basic "},
        {"ApiKeyHeader", AuthScheme::ApiKeyHeader, "", kSecret, "X-Service-Key", ""},
        {"OAuth2ClientCredentials", AuthScheme::OAuth2ClientCredentials, "", kSecret, "",
         "Bearer "},
    };
    for (const auto& c : cases) {
        INFO(c.name);
        auto r = request();
        const Bytes user = bytes(c.user);
        const Bytes secret = bytes(c.secret);
        const AuthInjection auth{c.scheme, std::string{c.header_name}};
        std::size_t with_needle = 0;
        bool injected = false;
        {
            FreedBlockScan scan{c.secret, c.user, c.value_prefix};
            injected = inject_credential(r, auth, CredentialView{user, secret}).has_value();
            scan.stop();
            with_needle = scan.blocks_with_needle();
        }
        REQUIRE(injected);
        REQUIRE(r.headers.size() == 2);
        CHECK(with_needle == 0);
    }
}

// -- oversized values ---------------------------------------------------------------------------

TEST_CASE("T-FREED an oversized value is refused before anything is allocated",
          "[outbound_injection_freed]") {
    // Each value is one byte over what its scheme allows (the sizes are the ones of
    // test_outbound_injection.cpp). Nothing is built for it, so no heap block is released while
    // the call runs.
    struct Case {
        const char* name;
        AuthScheme scheme;
        std::size_t user_bytes;
        std::size_t secret_bytes;
        std::string_view header_name;
    };
    const Case cases[] = {
        {"Bearer", AuthScheme::BearerStatic, 0, kMaxHeaderValueBytes - 7 + 1, ""},
        {"OAuth2ClientCredentials", AuthScheme::OAuth2ClientCredentials, 0,
         kMaxHeaderValueBytes - 7 + 1, ""},
        {"ApiKeyHeader", AuthScheme::ApiKeyHeader, 0, kMaxHeaderValueBytes + 1, "X-Service-Key"},
        {"Basic", AuthScheme::Basic, 0, 3066, ""},
        {"Basic with a user", AuthScheme::Basic, 40, 3026, ""},
    };
    for (const auto& c : cases) {
        INFO(c.name);
        auto r = request();
        const Bytes user(c.user_bytes, static_cast<std::uint8_t>('u'));
        const Bytes secret(c.secret_bytes, static_cast<std::uint8_t>('s'));
        const AuthInjection auth{c.scheme, std::string{c.header_name}};
        std::expected<void, InjectFault> result;
        std::size_t freed = 0;
        {
            FreedBlockScan scan{kSecret};
            result = inject_credential(r, auth, CredentialView{user, secret});
            scan.stop();
            freed = scan.blocks_freed();
        }
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error() == InjectFault::BadCredentialBytes);
        CHECK(r.headers.size() == 1);
        CHECK(freed == 0);
    }
}

// -- the token answer parser and the token call ---------------------------------------------------

namespace {

// Longer than the 15 characters a libstdc++ string holds inline, and well past 30, so the JSON
// tree's copy of each is one heap block that starts with the text.
constexpr std::string_view kAnswerToken = "tok-0123456789-abcdefghij-0123456789-ABCDEFGHIJ";
constexpr std::string_view kAnswerOther = "refresh-0123456789-abcdefghij-0123456789-KLMNOP";
constexpr std::string_view kAnswerNested = "nested-0123456789-abcdefghij-0123456789-QRSTUV";

/// Blocks released in the window of `work` that start with one of the three answer strings.
template <typename Work> std::size_t starting_blocks(Work&& work) {
    FreedBlockScan scan{{kAnswerToken, kAnswerOther, kAnswerNested},
                        FreedBlockScan::Match::AtStart};
    std::forward<Work>(work)();
    scan.stop();
    return scan.blocks_with_needle();
}

std::string json_string(std::string_view s) {
    return "\"" + std::string{s} + "\"";
}

} // namespace

TEST_CASE("T-FREED the scan sees a string of a JSON tree that is not zeroed",
          "[outbound_injection_freed]") {
    // The control for the cases below: a tree destroyed without zero_strings leaves a block that
    // starts with the string, so a zero count below is a result and not a blind scan.
    const std::size_t found = starting_blocks([] {
        const nlohmann::json tree = std::string{kAnswerToken};
        (void)tree;
    });
    CHECK(found >= 1);
}

TEST_CASE("T-FREED a parsed token answer leaves no string of the document in a freed block",
          "[outbound_injection_freed]") {
    const std::string nested_member = ",\"extra\":{\"list\":[" + json_string(kAnswerNested) + "]}";
    const std::string other_member = ",\"refresh_token\":" + json_string(kAnswerOther);
    // Each answer and whether the parser reads it as a token. The strings sit at the top level,
    // inside an object and inside an array in an object.
    struct Case {
        const char* name;
        std::string body;
        bool accepted;
    };
    const std::vector<Case> cases = {
        {"a token",
         "{\"access_token\":" + json_string(kAnswerToken) +
             ",\"token_type\":\"Bearer\",\"expires_in\":60" + other_member + nested_member + "}",
         true},
        {"no access token", "{\"token_type\":\"Bearer\"" + other_member + nested_member + "}",
         false},
        {"an access token that is not usable",
         "{\"access_token\":" + json_string(std::string{kAnswerToken} + " with a space") +
             ",\"token_type\":\"Bearer\"" + other_member + nested_member + "}",
         false},
        {"a token type that is not bearer",
         "{\"access_token\":" + json_string(kAnswerToken) + ",\"token_type\":\"mac\"" +
             other_member + nested_member + "}",
         false},
        {"an expiry that is not usable",
         "{\"access_token\":" + json_string(kAnswerToken) +
             ",\"token_type\":\"bearer\",\"expires_in\":0" + other_member + nested_member + "}",
         false},
        {"a document that is not an object",
         "[" + json_string(kAnswerToken) + "," + json_string(kAnswerOther) + ",[" +
             json_string(kAnswerNested) + "]]",
         false},
        {"a key that repeats",
         "{\"access_token\":" + json_string(kAnswerToken) + ",\"access_token\":\"x\"" +
             other_member + nested_member + "}",
         false},
        {"bytes after the object",
         "{\"access_token\":" + json_string(kAnswerToken) + ",\"token_type\":\"bearer\"" +
             other_member + nested_member + "} x",
         false},
        {"a document cut short",
         "{\"access_token\":" + json_string(kAnswerToken) + other_member + ",\"extra\":[" +
             json_string(kAnswerNested) + ",",
         false},
        {"an integer beyond 64 bits",
         "{\"access_token\":" + json_string(kAnswerToken) + other_member + nested_member +
             ",\"n\":123456789012345678901234567890}",
         false},
    };
    for (const auto& c : cases) {
        INFO(c.name);
        bool accepted = false;
        const std::size_t left = starting_blocks([&] {
            const auto parsed = parse_token_response(c.body);
            accepted = parsed.has_value();
        });
        CHECK(accepted == c.accepted);
        CHECK(left == 0);
    }
}

TEST_CASE("T-FREED a refused JSON document leaves no string of its partial tree in a freed block",
          "[outbound_injection_freed]") {
    const std::vector<std::pair<const char*, std::string>> cases = {
        {"a key that repeats", "{\"a\":" + json_string(kAnswerToken) + ",\"b\":[" +
                                   json_string(kAnswerOther) + "],\"a\":1}"},
        {"bytes after the document", "{\"a\":" + json_string(kAnswerToken) + ",\"b\":{\"c\":[" +
                                         json_string(kAnswerNested) + "]}} x"},
        {"a document cut short",
         "{\"a\":" + json_string(kAnswerToken) + ",\"b\":[" + json_string(kAnswerOther) + ","},
        {"a misplaced comma",
         "[" + json_string(kAnswerToken) + "," + json_string(kAnswerOther) + ",]"},
        {"an integer beyond 64 bits",
         "{\"a\":" + json_string(kAnswerToken) + ",\"n\":123456789012345678901234567890}"},
    };
    for (const auto& [name, body] : cases) {
        INFO(name);
        bool refused = false;
        const std::size_t left = starting_blocks(
            [&] { refused = !yuzu::server::outbound::parse_strict(body, 1 << 20).has_value(); });
        CHECK(refused);
        CHECK(left == 0);
    }
}

namespace {

constexpr std::string_view kCallSecret = "Secret-0123456789-abcdefghijklmnopqrstuvwxyz";
constexpr std::string_view kCallId = "client-0123456789-abcdef";

/// Answers every call with one stored answer and records nothing; throws instead when asked.
class StoredAnswerTransport final : public OutboundTransport {
public:
    SendResult stored;
    bool throws = false;

    SendResult send(const PreparedRequest&, Deadline) override {
        if (throws)
            throw std::runtime_error("transport failed");
        return stored;
    }
};

SendResult stored_answer(int status, std::string body) {
    SendResult r;
    r.core.outcome = SendOutcome::Definite;
    r.core.reason = OutcomeReason::Complete;
    r.core.status = status;
    r.core.response_body = std::move(body);
    return r;
}

OpenedCredential opened_credential() {
    std::string both{kCallId};
    both += kCallSecret;
    yuzu::server::SecureBuffer buf{std::span<const std::uint8_t>{
        reinterpret_cast<const std::uint8_t*>(both.data()), both.size()}};
    return OpenedCredential{std::move(buf), 0, kCallId.size(), kCallId.size(), kCallSecret.size()};
}

OAuthSettings settings(OAuthClientAuth style) {
    OAuthSettings oauth;
    oauth.token_host = "login.example.test";
    oauth.token_port = 443;
    oauth.token_path = "/oauth/token";
    oauth.client_auth = style;
    return oauth;
}

} // namespace

TEST_CASE("T-FREED a token call leaves no copy of the credential or of the answer in a freed block",
          "[outbound_injection_freed]") {
    std::string joined{kCallId};
    joined += ':';
    joined += kCallSecret;
    std::string basic_value;
    detail::append_base64(basic_value, joined);

    struct Case {
        const char* name;
        OAuthClientAuth style;
        SendResult answer;
        bool throws;
    };
    // The answers echo the secret and the id in their body, as a vendor that reflects a request
    // may. A 200 carries a token: it is held in a wiping buffer and destroyed in the window.
    const std::string echo = "{\"error\":\"bad\",\"description\":\"" + std::string{kCallSecret} +
                             " " + std::string{kCallId} + "\"}";
    const std::string token_answer =
        "{\"access_token\":\"" + std::string{kAnswerToken} + "\",\"token_type\":\"bearer\"}";
    const std::vector<Case> cases = {
        {"form, refused", OAuthClientAuth::Form, stored_answer(401, echo), false},
        {"basic, refused", OAuthClientAuth::Basic, stored_answer(401, echo), false},
        {"form, a token", OAuthClientAuth::Form, stored_answer(200, token_answer), false},
        {"basic, a token", OAuthClientAuth::Basic, stored_answer(200, token_answer), false},
        {"form, the transport throws", OAuthClientAuth::Form, stored_answer(200, echo), true},
        {"basic, the transport throws", OAuthClientAuth::Basic, stored_answer(200, echo), true},
    };
    for (const auto& c : cases) {
        INFO(c.name);
        StoredAnswerTransport transport;
        transport.stored = c.answer;
        transport.throws = c.throws;
        const OAuthSettings oauth = settings(c.style);
        const OpenedCredential credential = opened_credential();
        bool threw = false;
        std::size_t with_needle = 0;
        {
            FreedBlockScan scan{kCallSecret, kCallId, joined, basic_value, kAnswerToken};
            try {
                const TokenCall call = call_token_endpoint(
                    transport, oauth, "https", yuzu::server::DestinationPolicy::public_only(),
                    std::nullopt, credential, std::chrono::seconds{10});
                (void)call;
            } catch (const std::runtime_error&) {
                threw = true;
            }
            scan.stop();
            with_needle = scan.blocks_with_needle();
        }
        CHECK(threw == c.throws);
        CHECK(with_needle == 0);
    }
}

// -- the CA bundle reader ------------------------------------------------------------------------

namespace {

// Valid Base64 text (a multiple of four characters) that decodes to bytes that are not a
// certificate, longer than the inline buffer of a string.
constexpr std::string_view kBlockMarker = "KEYBYTESmarkerKEYBYTESmarker0123456789ABCDEFGHIJ";
static_assert(kBlockMarker.size() % 4 == 0 && kBlockMarker.size() > 15);

std::string marked_block() {
    std::string block{"-----BEGIN CERTIFICATE-----\n"};
    block += kBlockMarker;
    block += "\n-----END CERTIFICATE-----\n";
    return block;
}

} // namespace

TEST_CASE("T-FREED a refused CA block leaves no copy of its text in a freed block",
          "[outbound_injection_freed]") {
    const std::string input = marked_block();

    // The control: the same scan finds the marker in an ordinary copy of the block that is not
    // zeroed, so a zero count below is a result and not a blind scan.
    std::size_t found = 0;
    {
        FreedBlockScan scan{kBlockMarker};
        { const std::string leaky{input}; }
        scan.stop();
        found = scan.blocks_with_needle();
    }
    CHECK(found == 1);

    std::expected<std::string, TlsFault> canonical;
    std::vector<CaCertificateInfo> described;
    std::size_t with_needle = 0;
    {
        FreedBlockScan scan{kBlockMarker};
        canonical = canonical_ca_bundle(input);
        described = describe_ca_bundle(input);
        scan.stop();
        with_needle = scan.blocks_with_needle();
    }
    REQUIRE_FALSE(canonical.has_value());
    CHECK(canonical.error() == TlsFault::CaNotCertificates);
    CHECK(described.empty());
    CHECK(with_needle == 0);
}
