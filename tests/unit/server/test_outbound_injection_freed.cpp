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
 * WHAT IT DOES NOT OBSERVE. Bytes that sit in a string's small-string buffer (a credential or
 * a final value of 15 characters or fewer in libstdc++) are on the stack or inside the request,
 * not in a freed block; the header comment lists that residual as a known limit. The credentials
 * here are longer, so every copy of them is on the heap. Bytes inside httplib are out of reach
 * here. Linux only (malloc_usable_size from <malloc.h>): the meson entry is guarded the same way.
 */
#include "outbound_credential_injection.hpp"

#include <catch2/catch_test_macros.hpp>

#include <malloc.h>

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <new>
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
constexpr std::size_t kMaxNeedles = 4;

thread_local bool g_armed = false;
thread_local Needle g_needles[kMaxNeedles];
thread_local std::size_t g_needle_count = 0;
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
        if (g_needles[i].size != 0 &&
            ::memmem(p, n, g_needles[i].data, g_needles[i].size) != nullptr)
            hit = true;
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
    FreedBlockScan(std::initializer_list<std::string_view> needles) {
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
