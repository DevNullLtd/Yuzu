/**
 * test_keychain_read.cpp -- yuzu::agent::read_keychain_bounded (#3246, #2318a).
 *
 * These exist because of the same defect class covered by
 * test_passwd_lookup.cpp: a synchronous CoreFoundation/Security call
 * (SecItemCopyMatching) has no deadline or cancellation primitive of its
 * own, and an uncancellable block on the agent's bounded ThreadPool pins a
 * worker per request.
 *
 * The load-bearing case is therefore NOT "a keychain read resolves" -- it is
 * "a read that NEVER RETURNS still gives the caller its thread back inside
 * the budget". A suite that only proved the happy path would leave the
 * actual regression unobserved.
 *
 * The header-only detail::bounded_keychain_call template is also what makes
 * the per-image outstanding-call ceiling's Rejected path reachable and
 * deterministic (no threads, no timing) -- see the ceiling-saturation case
 * below, adapted from test_bounded_wait.cpp's own M3 rejection case.
 *
 * Structural guarantee this file does NOT re-verify as a Catch2 assertion:
 * the no-default-argument invariant on read_keychain_bounded_for_test is
 * enforced by this package's own grep verification, and a real dlclose()-
 * during-a-wedged-read fixture needs the actual certificates plugin binary
 * (owned by B3) and is integration-level, not a B1 unit test.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/keychain_read.hpp>

#include "test_helpers.hpp"
#include "test_getenv.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <bounded_wait.hpp> // yuzu::shared::detail::{g_outstanding_bounded_calls,kMaxOutstandingBoundedCalls,OutstandingCallGuard}

#include <cstdlib> // yuzu::test::get_env

using namespace std::chrono_literals;
using yuzu::agent::classify_empty_query;
using yuzu::agent::fold_read_cap;
using yuzu::agent::KeychainReadResult;
using yuzu::agent::KeychainReadStatus;
using yuzu::agent::keychain_status_readable;
using yuzu::agent::read_keychain_bounded;
using yuzu::agent::read_keychain_bounded_for_test;
using yuzu::agent::detail::bounded_keychain_call;

namespace {

KeychainReadResult make(KeychainReadStatus st, std::vector<std::vector<unsigned char>> certs = {},
                        std::string detail = {}) {
    KeychainReadResult r;
    r.status = st;
    r.certs_der = std::move(certs);
    r.detail = std::move(detail);
    return r;
}

} // namespace

TEST_CASE("read_keychain_bounded returns a Completed result unchanged, byte-identical",
         "[keychain][agent]") {
    std::vector<unsigned char> a{0x30, 0x01, 0x02};
    std::vector<unsigned char> b{0x30, 0x03, 0x04, 0x05};
    // Captured BY VALUE, not by reference: a timeout (however unlikely at
    // 5s for a fast lambda) leaves the detached thread running past this
    // scope's return, and a reference into stack-owned `a`/`b` would then be
    // a use-after-free.
    auto res = read_keychain_bounded_for_test("/tmp/whatever.keychain", 5s,
                                               [a, b](const std::string&) {
                                                   return make(KeychainReadStatus::Completed, {a, b}, "ok");
                                               });
    REQUIRE(res.ok());
    CHECK(res.status == KeychainReadStatus::Completed);
    REQUIRE(res.certs_der.size() == 2);
    CHECK(res.certs_der[0] == a);
    CHECK(res.certs_der[1] == b);
    CHECK(res.detail == "ok");
}

TEST_CASE("read_keychain_bounded passes NotReadable/OpenFailed/Truncated through unchanged",
         "[keychain][agent]") {
    auto not_readable = read_keychain_bounded_for_test("/tmp/x", 5s, [](const std::string&) {
        return make(KeychainReadStatus::NotReadable, {}, "not readable");
    });
    CHECK_FALSE(not_readable.ok());
    CHECK(not_readable.status == KeychainReadStatus::NotReadable);
    CHECK(not_readable.detail == "not readable");

    auto open_failed = read_keychain_bounded_for_test("/tmp/x", 5s, [](const std::string&) {
        return make(KeychainReadStatus::OpenFailed, {}, "SecKeychainOpen failed (-25294)");
    });
    CHECK_FALSE(open_failed.ok());
    CHECK(open_failed.status == KeychainReadStatus::OpenFailed);
    CHECK(open_failed.detail == "SecKeychainOpen failed (-25294)");

    auto truncated = read_keychain_bounded_for_test("/tmp/x", 5s, [](const std::string&) {
        return make(KeychainReadStatus::Truncated, {{0x30, 0x01}}, "capped");
    });
    CHECK(truncated.ok());
    CHECK(truncated.status == KeychainReadStatus::Truncated);
    REQUIRE(truncated.certs_der.size() == 1);
    CHECK(truncated.certs_der[0] == std::vector<unsigned char>{0x30, 0x01});
    CHECK(truncated.detail == "capped");
}

TEST_CASE("read_keychain_bounded gives the caller its thread back when the read never returns",
         "[keychain][agent]") {
    // THE regression test. `stop` outlives this scope deliberately: the
    // detached read thread is still holding it after we stop waiting, which
    // is precisely the abandonment the primitive promises. A shared_ptr
    // captured by value keeps it alive for whoever finishes last -- a
    // stack-local flag here would be a use-after-free the moment we return.
    auto stop = std::make_shared<std::atomic<bool>>(false);
    // Discriminator: TimedOut is ALSO what a rejection at the ceiling could
    // look like if not distinguished; `entered` proves the read really ran
    // and we really waited, not that the call was refused outright.
    auto entered = std::make_shared<std::atomic<bool>>(false);

    // Budget widened from an original 200ms (code-review CXR-04): this test
    // races the caller's cv.wait_for deadline against the OS actually
    // scheduling the detached thread that sets `entered`. Under transient
    // load right after a fresh compile, 200ms was observed to occasionally
    // elapse before the detached thread got a scheduling slot at all
    // (entered still false when the caller's wait returned) -- not a defect
    // in the primitive, just too little headroom for two threads to race
    // for CPU time. 500ms/400ms keeps the same ~75% safety-margin ratio
    // while giving the scheduler enough room in practice; the upper bound
    // (waited < 10s) is the actual correctness assertion this test exists
    // to make -- the caller must get its thread back, not hang forever.
    // Captured before the read starts so we can tell, below, when the
    // abandoned thread's OutstandingCallGuard has actually released --
    // g_outstanding_bounded_calls is shared process-wide (this image's copy;
    // see the ceiling test below), so a guard this test leaves outstanding
    // past its own scope would corrupt that test's saturation count.
    //
    // The baseline must be ZERO, not whatever the counter happens to read here
    // (seen in the nightly ASan leg as `baseline 1, then 0`: the check read `0 == 1`
    // with the counter at 0 and the baseline at 1). The counter is shared with every
    // bounded_call_ex consumer in this binary, and an earlier test case's abandoned
    // worker can still hold a guard when this one starts. Sampling that as the
    // baseline made the closing check wait for a value the counter would never
    // return to: the earlier worker retired (1 -> 0) and the loop below spun its
    // whole 5 s for 1. Settle to zero first, as the saturation test below does.
    // The deadline is a liveness bound only (spin_until scales it on a sanitizer
    // leg). A settle that times out means a guard from an earlier case is still held:
    // that is CHECKed (non-fatal) so it is visible. Otherwise it would be absorbed into
    // the baseline below, and the final REQUIRE would fail spuriously (counter under
    // baseline) when that guard retired, with nothing pointing at the earlier case.
    CHECK(yuzu::test::spin_until(
        [] {
            return yuzu::shared::detail::g_outstanding_bounded_calls.load(
                       std::memory_order_relaxed) == 0;
        },
        10s));
    const auto baseline =
        yuzu::shared::detail::g_outstanding_bounded_calls.load(std::memory_order_relaxed);

    auto started = std::chrono::steady_clock::now();
    auto res = read_keychain_bounded_for_test("/tmp/wedged.keychain", 500ms,
                                               [stop, entered](const std::string&) {
                                                   entered->store(true, std::memory_order_relaxed);
                                                   while (!stop->load(std::memory_order_relaxed))
                                                       std::this_thread::sleep_for(5ms);
                                                   return make(KeychainReadStatus::Completed);
                                               });
    auto waited = std::chrono::steady_clock::now() - started;

    CHECK(res.status == KeychainReadStatus::TimedOut);
    CHECK_FALSE(res.ok());
    CHECK(entered->load(std::memory_order_relaxed)); // the read really ran
    CHECK(waited >= 400ms);                          // and we really waited the budget out
    CHECK(waited < 10s);

    stop->store(true, std::memory_order_relaxed); // let the detached thread retire

    // Wait for the retirement to actually land (fn() returns -> the guard's
    // destructor runs within microseconds, per bounded_call_ex) before this
    // TEST_CASE returns. Without this, a still-outstanding guard from this
    // test can survive into the ceiling-saturation test below and let its
    // "Rejected" call through uncontended -- a real, observed flake (a
    // quality-engineer governance pass caught it failing ~1 run in 6).
    (void)yuzu::test::spin_until(
        [&] {
            return yuzu::shared::detail::g_outstanding_bounded_calls.load(
                       std::memory_order_relaxed) == baseline;
        },
        10s);
    REQUIRE(yuzu::shared::detail::g_outstanding_bounded_calls.load(std::memory_order_relaxed) ==
            baseline);
}

TEST_CASE("read_keychain_bounded refuses to start a read it cannot wait for",
         "[keychain][agent]") {
    std::atomic<bool> called{false};
    auto called_marker = &called;
    auto res = read_keychain_bounded_for_test("/tmp/x", 0ms, [called_marker](const std::string&) {
        called_marker->store(true);
        return make(KeychainReadStatus::Completed);
    });
    CHECK(res.status == KeychainReadStatus::TimedOut);
    CHECK_FALSE(called.load());

    std::atomic<bool> neg_called{false};
    auto neg_marker = &neg_called;
    auto neg = read_keychain_bounded_for_test("/tmp/x", -5ms, [neg_marker](const std::string&) {
        neg_marker->store(true);
        return make(KeychainReadStatus::Completed);
    });
    CHECK(neg.status == KeychainReadStatus::TimedOut);
    CHECK_FALSE(neg_called.load());
}

TEST_CASE("read_keychain_bounded reports a throwing read as a non-arrival, not a crash",
         "[keychain][agent]") {
    auto res = read_keychain_bounded_for_test("/tmp/x", 50ms, [](const std::string&) -> KeychainReadResult {
        throw std::runtime_error("securityd exploded");
    });
    CHECK(res.status == KeychainReadStatus::TimedOut);
    CHECK_FALSE(res.ok());
}

// The exported read_keychain_bounded_for_test's bounded_call_ex instantiation
// lives in the agent-core dylib and consults THAT image's own copy of
// bounded_wait.hpp's ceiling counter -- an inline variable compiled under
// -fvisibility=hidden (root meson.build), so it is not coalesced across a
// dylib/executable boundary. Held guards acquired from this test executable
// can only saturate this executable's copy, not the dylib's, so the
// Rejected mapping is exercised here by instantiating the SAME header-only
// template (detail::bounded_keychain_call) in this image instead -- see
// keychain_read.hpp's "THE OUTSTANDING-CALL CEILING IS PER IMAGE" section.
TEST_CASE("bounded_keychain_call reports Rejected, and never invokes fn, at the outstanding-call ceiling",
         "[keychain][agent]") {
    using yuzu::shared::detail::g_outstanding_bounded_calls;
    using yuzu::shared::detail::kMaxOutstandingBoundedCalls;
    using yuzu::shared::detail::OutstandingCallGuard;

    // Ceiling-free control, in THIS image: proves the template's Completed
    // leg works here before the Rejected assertion below relies on it not
    // being vacuous (mirrors test_bounded_wait.cpp:183-188).
    {
        std::vector<unsigned char> blob{0x30, 0x01, 0x02};
        auto ok = bounded_keychain_call(2000ms, [blob]() -> KeychainReadResult {
            return make(KeychainReadStatus::Completed, {blob});
        });
        CHECK(ok.status == KeychainReadStatus::Completed);
        REQUIRE(ok.certs_der.size() == 1);
        CHECK(ok.certs_der[0] == blob);
    }

    // This test's saturation loop assumes it starts from zero outstanding
    // calls in this image. g_outstanding_bounded_calls is shared by every
    // bounded_call_ex consumer linked into this same test binary, not just
    // this file's own tests -- a sibling test elsewhere (test_bounded_wait's
    // own rejection case, test_passwd_lookup, etc.) can hold a guard for a
    // few milliseconds around the exact moment this test starts, especially
    // under heavy concurrent CPU load (observed once in practice, at a
    // ~1-in-dozens rate, coinciding with several other unrelated build/test
    // processes competing for cores on this Mac). Poll-wait for it to settle
    // rather than asserting immediately, so a transient overlap from an
    // unrelated test doesn't produce a spurious hard failure here; only a
    // genuine, permanent leak trips the REQUIRE below.
    {
        auto deadline = std::chrono::steady_clock::now() + 5s;
        while (g_outstanding_bounded_calls.load() != 0 &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(5ms);
        }
    }
    // If it still hasn't settled, fail loudly here instead of discovering it
    // as a flaky Completed/entered mismatch three assertions down.
    REQUIRE(g_outstanding_bounded_calls.load() == 0);

    // Saturate the ceiling from THIS thread, so the next call is rejected
    // deterministically rather than by racing real work. No threads, no
    // timing -- same discipline as test_bounded_wait.cpp's M3 case.
    std::vector<OutstandingCallGuard> held;
    while (g_outstanding_bounded_calls.load() <= kMaxOutstandingBoundedCalls) {
        auto g = OutstandingCallGuard::try_acquire();
        if (!g)
            break;
        held.push_back(std::move(*g));
    }

    bool entered = false;
    auto res = bounded_keychain_call(2000ms, [&entered]() -> KeychainReadResult {
        entered = true;
        return make(KeychainReadStatus::Completed);
    });

    CHECK(res.status == KeychainReadStatus::Rejected);
    CHECK(res.certs_der.empty());
    CHECK_FALSE(entered); // the callable was never invoked

    held.clear(); // release the ceiling for later test cases
}

TEST_CASE("keychain_status_readable / classify_empty_query / fold_read_cap -- pure classification",
         "[keychain][agent]") {
    CHECK_FALSE(keychain_status_readable(0));
    CHECK(keychain_status_readable(2));
    CHECK(keychain_status_readable(3));
    CHECK_FALSE(keychain_status_readable(1));

    CHECK(classify_empty_query(true) == KeychainReadStatus::Completed);
    CHECK(classify_empty_query(false) == KeychainReadStatus::NotReadable);

    CHECK(fold_read_cap(5, 5, 2000) == KeychainReadStatus::Completed);
    CHECK(fold_read_cap(5, 4, 2000) == KeychainReadStatus::Truncated);
    CHECK(fold_read_cap(2001, 2000, 2000) == KeychainReadStatus::Truncated);
    CHECK(fold_read_cap(0, 0, 2000) == KeychainReadStatus::Completed);
}

#if defined(__APPLE__) && defined(YUZU_HAVE_SECURITY_FRAMEWORK)

TEST_CASE("the bounded keychain read resolves a real system keychain", "[keychain][agent]") {
    // Skip ONLY on TimedOut/Rejected -- a wedged securityd or an exhausted
    // ceiling on the build host is an environment fact, not a defect. Every
    // other status is a real failure and must FAIL.
    auto res = read_keychain_bounded("/System/Library/Keychains/SystemRootCertificates.keychain", 15s);
    if (res.status == KeychainReadStatus::TimedOut || res.status == KeychainReadStatus::Rejected) {
        WARN("skipping: keychain read timed out or was rejected on this host");
        return;
    }
    REQUIRE(res.ok());
    REQUIRE_FALSE(res.certs_der.empty());
    for (const auto& der : res.certs_der) {
        REQUIRE_FALSE(der.empty());
        CHECK(der[0] == 0x30); // DER SEQUENCE tag
    }
}

TEST_CASE("the bounded keychain read reports OpenFailed for a nonexistent path", "[keychain][agent]") {
    auto res = read_keychain_bounded("/tmp/yuzu_test_no_such_keychain_zzz", 15s);
    CHECK(res.status == KeychainReadStatus::OpenFailed);
}

TEST_CASE("the bounded keychain read reports OpenFailed for a non-keychain file", "[keychain][agent]") {
    auto res = read_keychain_bounded("/etc/hosts", 15s);
    CHECK(res.status == KeychainReadStatus::OpenFailed);
}

// HIDDEN probe case: never runs in the normal suite (Catch2 `[.]` tag). The
// integrator uses this against an empty readable keychain and a chmod-000
// copy at WS-B wave-1 integration to fill in the measured-bits comment in
// keychain_read.cpp -- see the WS-B integration plan. Asserts nothing.
TEST_CASE("keychain-probe: manual read of YUZU_KEYCHAIN_PROBE_PATH", "[.][keychain-probe]") {
    const char* path = yuzu::test::get_env("YUZU_KEYCHAIN_PROBE_PATH");
    if (!path) {
        WARN("YUZU_KEYCHAIN_PROBE_PATH not set -- nothing to probe");
        return;
    }
    auto res = read_keychain_bounded(path, 15s);
    const char* status_name = "?";
    switch (res.status) {
    case KeychainReadStatus::Completed: status_name = "Completed"; break;
    case KeychainReadStatus::Truncated: status_name = "Truncated"; break;
    case KeychainReadStatus::NotReadable: status_name = "NotReadable"; break;
    case KeychainReadStatus::OpenFailed: status_name = "OpenFailed"; break;
    case KeychainReadStatus::TimedOut: status_name = "TimedOut"; break;
    case KeychainReadStatus::Rejected: status_name = "Rejected"; break;
    }
    WARN("status=" << status_name << " certs=" << res.certs_der.size() << " detail=" << res.detail);
}

#endif

// =====================================================================================================
// The reads of the certificates plugin's discover action (ADR-3010): read_keychain_page_bounded,
// read_keychain_search_list_bounded and read_trust_settings_page_bounded. Each is one exported function on
// the single-flight driver with a process-wide slot of its own; the injected-reader cases below share those
// slots, so each one that blocks a reader opens its gate with a ScopeExit and waits for the slot to recover.
//
// MUTATION NOTES (each case FAILS if the named rule is removed):
//  - page plan: a floor that is inclusive, a run of equal ids split across pages, a first item dropped for
//    the byte cap, or an empty page that does not say `more` fails the plan cases.
//  - slots: two reads that share a slot, a read that starts a worker while another of its kind is blocked, or
//    a slot that does not recover when the first call returns fails the driver cases.
//  - trust text: keys not in alphabetical order, an unescaped separator, an empty settings array that is not
//    `trusted_for_all`, or a text over the bound fails the flatten cases.
// =====================================================================================================

#include <future>
#include <set>

#include <sha256.hpp>

namespace {

using yuzu::agent::KeychainItem;
using yuzu::agent::KeychainList;
using yuzu::agent::KeychainPage;
using yuzu::agent::TrustSettingsRead;
using yuzu::agent::detail::PageCandidate;
using yuzu::agent::detail::plan_page;

std::vector<PageCandidate> candidates_of(std::initializer_list<const char*> ids, std::uint64_t len = 100) {
    std::vector<PageCandidate> out;
    std::size_t i = 0;
    for (const char* id : ids)
        out.push_back({id, len, i++});
    return out;
}

template <typename Result, typename Read>
void check_slot_cycle(Read read) {
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    yuzu::test::ScopeExit opener{release}; // a failing REQUIRE must not leave a worker wedged
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto calls = std::make_shared<std::atomic<int>>(0);
    const std::function<Result()> stalled = [opened = gate.get_future().share(), entered, calls] {
        if (++*calls == 1)
            entered->set_value();
        opened.wait();
        return Result{};
    };
    const auto first = read(200ms, stalled);
    CHECK(first.status == yuzu::agent::BoundedStatus::TimedOut);
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);
    const auto second = read(5000ms, stalled);
    CHECK(second.status == yuzu::agent::BoundedStatus::Abandoned);
    CHECK(calls->load() == 1); // the second call started no worker
    release();
    CHECK(yuzu::test::spin_until([&] {
        return read(5000ms, [] {
                   Result r;
                   return r;
               }).status == yuzu::agent::BoundedStatus::Completed;
    }));
}

} // namespace

TEST_CASE("keychain page plan: ids above an exclusive floor, in order, whole runs, capped by items and bytes",
          "[keychain][agent][cert_store]") {
    const auto ids = [](const yuzu::agent::detail::PagePlan& p, const std::vector<PageCandidate>& c) {
        std::vector<std::string> out;
        for (const std::size_t i : p.selected)
            out.push_back(c[i].id);
        return out;
    };
    const auto c = candidates_of({"d", "a", "c", "b", "e"});
    // the whole keychain in id order
    auto all = plan_page(c, "", 10, 1u << 20, "", 0);
    CHECK(ids(all, c) == std::vector<std::string>{"a", "b", "c", "d", "e"});
    CHECK_FALSE(all.more);
    // the floor is exclusive
    auto above_b = plan_page(c, "b", 10, 1u << 20, "", 0);
    CHECK(ids(above_b, c) == std::vector<std::string>{"c", "d", "e"});
    // a cap of items: the next page starts above the last id of this one, so pages are disjoint and cover
    auto p1 = plan_page(c, "", 2, 1u << 20, "", 0);
    CHECK(ids(p1, c) == std::vector<std::string>{"a", "b"});
    CHECK(p1.more);
    auto p2 = plan_page(c, "b", 2, 1u << 20, "", 0);
    CHECK(ids(p2, c) == std::vector<std::string>{"c", "d"});
    CHECK(p2.more);
    auto p3 = plan_page(c, "d", 2, 1u << 20, "", 0);
    CHECK(ids(p3, c) == std::vector<std::string>{"e"});
    CHECK_FALSE(p3.more);
    // above the last id: empty and complete
    auto none = plan_page(c, "e", 2, 1u << 20, "", 0);
    CHECK(none.selected.empty());
    CHECK_FALSE(none.more);
    // max_items of 0 reads one
    CHECK(plan_page(c, "", 0, 1u << 20, "", 0).selected.size() == 1);
    // the byte cap keeps the first item whatever it weighs and then stops
    const auto heavy = candidates_of({"a", "b", "c"}, 5000);
    auto by_bytes = plan_page(heavy, "", 10, 100, "", 0);
    CHECK(by_bytes.selected.size() == 1);
    CHECK(by_bytes.more);
    auto fits = plan_page(heavy, "", 10, 10000, "", 0);
    CHECK(fits.selected.size() == 2);
    CHECK(fits.more);
}

TEST_CASE("keychain second copy: a failed copy leaves the item untouched and is never an id of no bytes",
          "[keychain][agent][cert_store]") {
    using yuzu::agent::TrustSettingsItem;
    using yuzu::agent::detail::take_certificate_copy;
    const std::vector<unsigned char> der = {0x30, 0x03, 0x02, 0x01, 0x05};

    // a copy that failed: false, and nothing of the item is set (the caller leaves it out and reports the page changed)
    KeychainItem failed;
    CHECK_FALSE(take_certificate_copy(failed, std::nullopt, "ab", 3, "", 0));
    CHECK(failed.id.empty());
    CHECK(failed.der.empty());
    CHECK(failed.der_len == 0);
    CHECK(failed.dup_index == 0);
    CHECK_FALSE(failed.over_object_bound);

    // a copy that answered: the id the caller hashed, the length, the bytes and the run position
    KeychainItem item;
    CHECK(take_certificate_copy(item, std::optional<std::span<const unsigned char>>(std::span<const unsigned char>(der)), "cd", 2, "", 0));
    CHECK(item.id == "cd");
    CHECK(item.der == der);
    CHECK(item.der_len == der.size());
    CHECK(item.dup_index == 2);
    CHECK_FALSE(item.over_object_bound);

    // the trust-settings item takes the same copy
    TrustSettingsItem trust;
    CHECK_FALSE(take_certificate_copy(trust, std::nullopt, "ef", 0, "", 0));
    CHECK(trust.id.empty());
    CHECK(take_certificate_copy(trust, std::optional<std::span<const unsigned char>>(std::span<const unsigned char>(der)), "ef", 1, "", 0));
    CHECK(trust.der == der);

    // over the ceiling of an object in pieces: measured and named, never copied
    const std::vector<unsigned char> big(yuzu::agent::kMaxKeychainPiecedBytes + 1, 0x41);
    KeychainItem over;
    CHECK(take_certificate_copy(over, std::optional<std::span<const unsigned char>>(std::span<const unsigned char>(big)), "ff", 0, "", 0));
    CHECK(over.over_object_bound);
    CHECK(over.der.empty());
    CHECK(over.der_len == big.size());
}

namespace {

std::vector<unsigned char> patterned(std::size_t n) {
    std::vector<unsigned char> d(n);
    for (std::size_t i = 0; i < n; ++i)
        d[i] = static_cast<unsigned char>((i * 131 + (i >> 12)) & 0xFF);
    return d;
}

std::optional<std::span<const unsigned char>> view(const std::vector<unsigned char>& v) {
    return std::span<const unsigned char>(v);
}

} // namespace

TEST_CASE("keychain_window: an object at the bound is whole, over it one piece at a time, over the ceiling none",
          "[keychain][agent][cert_store][pieces]") {
    using yuzu::agent::keychain_window;
    namespace ya = yuzu::agent;
    const auto same = [](ya::KeychainWindow a, std::size_t offset, std::size_t length) { return a.offset == offset && a.length == length; };
    CHECK(same(keychain_window(0, 0), 0, 0));
    CHECK(same(keychain_window(ya::kMaxKeychainObjectBytes, ya::kKeychainPieceBytes), 0, ya::kMaxKeychainObjectBytes));
    const std::size_t over = ya::kMaxKeychainObjectBytes + 1;
    CHECK(same(keychain_window(over, 0), 0, ya::kKeychainPieceBytes));
    CHECK(same(keychain_window(over, ya::kKeychainPieceBytes), ya::kKeychainPieceBytes, over - ya::kKeychainPieceBytes));
    CHECK(same(keychain_window(over, 1), 0, ya::kKeychainPieceBytes)); // not the start of a piece: the first piece
    CHECK(same(keychain_window(over, 2 * ya::kKeychainPieceBytes), 0, ya::kKeychainPieceBytes)); // past the end
    CHECK(same(keychain_window(ya::kMaxKeychainPiecedBytes, 4 * ya::kKeychainPieceBytes), 4 * ya::kKeychainPieceBytes,
               ya::kMaxKeychainPiecedBytes - 4 * ya::kKeychainPieceBytes));
    CHECK(same(keychain_window(ya::kMaxKeychainPiecedBytes + 1, 0), 0, 0));
    CHECK(ya::kKeychainPieceBytes <= ya::kMaxKeychainObjectBytes);
}

TEST_CASE("keychain second copy: an object over 4 MiB is one window, the asked one only for the asked id",
          "[keychain][agent][cert_store][pieces]") {
    using yuzu::agent::TrustSettingsItem;
    using yuzu::agent::detail::take_certificate_copy;
    namespace ya = yuzu::agent;
    const auto whole = patterned(5u << 20);
    KeychainItem first;
    REQUIRE(take_certificate_copy(first, view(whole), "aa", 0, "", 0));
    CHECK_FALSE(first.over_object_bound);
    CHECK(first.der_len == whole.size());
    CHECK(first.piece_offset == 0);
    CHECK((first.der == std::vector<unsigned char>(whole.begin(), whole.begin() + static_cast<std::ptrdiff_t>(ya::kKeychainPieceBytes))));

    TrustSettingsItem second;
    REQUIRE(take_certificate_copy(second, view(whole), "aa", 0, "aa", ya::kKeychainPieceBytes));
    CHECK(second.piece_offset == ya::kKeychainPieceBytes);
    CHECK(second.der_len == whole.size());
    CHECK((second.der == std::vector<unsigned char>(whole.begin() + static_cast<std::ptrdiff_t>(ya::kKeychainPieceBytes), whole.end())));
    std::vector<unsigned char> joined = first.der;
    joined.insert(joined.end(), second.der.begin(), second.der.end());
    CHECK((joined == whole));

    // the copy carries another id than the one the caller went on from: the first window, not that offset
    KeychainItem changed;
    REQUIRE(take_certificate_copy(changed, view(whole), "bb", 0, "aa", ya::kKeychainPieceBytes));
    CHECK(changed.piece_offset == 0);
    CHECK(changed.der.size() == ya::kKeychainPieceBytes);

    // an object of exactly the ceiling is five windows, the last the short one; one byte more is named, never copied
    const auto at = patterned(ya::kMaxKeychainPiecedBytes);
    std::vector<unsigned char> assembled;
    for (std::size_t off = 0; off < at.size(); off += ya::kKeychainPieceBytes) {
        KeychainItem piece;
        REQUIRE(take_certificate_copy(piece, view(at), "cc", 0, "cc", off));
        CHECK(piece.piece_offset == off);
        CHECK_FALSE(piece.over_object_bound);
        assembled.insert(assembled.end(), piece.der.begin(), piece.der.end());
    }
    CHECK((assembled == at));
}

TEST_CASE("keychain page plan: windows are what a run weighs, and a run of several that no page holds is reported",
          "[keychain][agent][cert_store][pieces]") {
    namespace ya = yuzu::agent;
    const std::uint64_t big = 5u << 20;
    std::vector<PageCandidate> two = {{"a", big, 0}, {"a", big, 1}};
    // two windows of 4,080 KiB are under 8 MiB
    CHECK(plan_page(two, "", 10, 8u << 20, "", 0).selected.size() == 2);
    std::vector<PageCandidate> three = {{"a", big, 0}, {"a", big, 1}, {"a", big, 2}};
    const auto none = plan_page(three, "", 10, 8u << 20, "", 0);
    CHECK(none.selected.empty());
    CHECK(none.more);
    // one copy is a page of its own however small the byte cap; the window of a later piece weighs what it carries
    CHECK(plan_page({{"a", big, 0}}, "", 10, 100, "", 0).selected.size() == 1);
    std::vector<PageCandidate> tail_pair = {{"a", big, 0}, {"a", big, 1}, {"a", big, 2}};
    const std::size_t tail = big - ya::kKeychainPieceBytes;
    CHECK(plan_page(tail_pair, "", 10, 3 * tail, "a", ya::kKeychainPieceBytes).selected.size() == 3);
    // a small run after the first is cut by bytes
    std::vector<PageCandidate> small = {{"a", 100, 0}, {"b", big, 1}, {"b", big, 2}};
    const auto cut = plan_page(small, "", 10, 5u << 20, "", 0);
    CHECK(cut.selected.size() == 1);
    CHECK(cut.more);
}

TEST_CASE("keychain page plan: a run of several whole certificates whose bytes are over the page is held by no page, the first included",
          "[keychain][agent][cert_store][page_budget]") {
    const std::uint64_t three_mib = 3u << 20; // each within the object bound: one window is the whole certificate
    const auto fits = plan_page({{"a", three_mib, 0}, {"a", three_mib, 1}}, "", 10, 8u << 20, "", 0);
    CHECK(fits.selected.size() == 2); // 6 MiB under 8 MiB
    CHECK_FALSE(fits.more);
    const auto none = plan_page({{"a", three_mib, 0}, {"a", three_mib, 1}, {"a", three_mib, 2}}, "", 10, 8u << 20, "", 0);
    CHECK(none.selected.empty()); // 9 MiB over 8 MiB: an empty page that says there is more, as for a run of pieced ones
    CHECK(none.more);
    // one of them is a page of its own however small the cap
    CHECK(plan_page({{"a", three_mib, 0}}, "", 10, 100, "", 0).selected.size() == 1);
}

TEST_CASE("keychain page tally: the values a copy adds are charged by the page rule, and a run the page cannot hold ends the page",
          "[keychain][agent][cert_store][page_budget]") {
    using yuzu::agent::detail::PageTally;
    PageTally t(100);
    t.next_run(0);
    CHECK(t.add(50)); // the first item of the page is held whatever it weighs
    CHECK(t.run_from() == 0);
    t.next_run(1);
    CHECK(t.run_from() == 1);
    CHECK(t.add(40)); // 90 of 100
    CHECK_FALSE(t.add(20)); // the second of the run takes the page to 110: the run is not held, the caller drops from run_from
    // a first run of several that does not fit is held by no page
    PageTally u(100);
    u.next_run(0);
    CHECK(u.add(90));
    CHECK_FALSE(u.add(20));
    // the first item alone may be over the budget, and nothing after it fits
    PageTally w(100);
    w.next_run(0);
    CHECK(w.add(1u << 20));
    w.next_run(1);
    CHECK_FALSE(w.add(0));
    // a run that exactly fills the page is held
    PageTally x(100);
    x.next_run(0);
    CHECK(x.add(60));
    x.next_run(1);
    CHECK(x.add(25));
    CHECK(x.add(15));
}

TEST_CASE("keychain item bytes: a page is charged the window and every value the item carries",
          "[keychain][agent][cert_store][page_budget]") {
    using yuzu::agent::KeychainItem;
    using yuzu::agent::TrustSettingsItem;
    KeychainItem k;
    k.der.assign(1000, 0x30);
    k.label.assign(5000, 'l');
    CHECK(yuzu::agent::detail::keychain_item_bytes(k) == 6000);
    k.label_over_bound = true; // a label refused whole carries no value and costs none
    k.label.clear();
    CHECK(yuzu::agent::detail::keychain_item_bytes(k) == 1000);
    TrustSettingsItem t;
    t.der.assign(1000, 0x30);
    t.constraints = {"result=1", std::string(70000, 'c'), "trusted_for_all"};
    CHECK(yuzu::agent::detail::trust_item_bytes(t) == 1000 + 8 + 70000 + 15);
}

TEST_CASE("keychain page plan: identical certificates are one run, never split, and a run over the page is reported",
          "[keychain][agent][cert_store]") {
    const auto c = candidates_of({"b", "a", "a", "c", "a"});
    // three of "a" in result order: dup indexes 0, 1, 2
    auto plan = plan_page(c, "", 10, 1u << 20, "", 0);
    REQUIRE(plan.selected.size() == 5);
    CHECK(plan.dup == std::vector<std::uint32_t>{0, 1, 2, 0, 0});
    CHECK(plan.selected[0] == 1); // the first "a" in result order
    CHECK(plan.selected[1] == 2);
    CHECK(plan.selected[2] == 4);
    // a cap of 2 would end inside the run of three: the whole run waits for the next page
    auto cut = plan_page(c, "", 2, 1u << 20, "", 0);
    CHECK(cut.selected.empty());
    CHECK(cut.more); // a run longer than the page: an empty page that says there is more
    auto cap3 = plan_page(c, "", 3, 1u << 20, "", 0);
    CHECK(cap3.selected.size() == 3);
    CHECK(cap3.more);
    auto after = plan_page(c, "a", 3, 1u << 20, "", 0);
    CHECK(after.selected.size() == 2); // b, c
    CHECK_FALSE(after.more);
}

TEST_CASE("keychain field bound: a text is judged by its length, and one over the bound is refused before it is built",
          "[keychain][agent][cert_store]") {
    using yuzu::agent::kMaxKeychainPiecedPropBytes;
    using yuzu::agent::detail::fits_field_bound;
    CHECK(fits_field_bound(0));
    CHECK(fits_field_bound(yuzu::agent::kMaxTrustConstraintBytes + 1)); // a long text is read whole
    CHECK(fits_field_bound(kMaxKeychainPiecedPropBytes));
    CHECK_FALSE(fits_field_bound(kMaxKeychainPiecedPropBytes + 1));
    CHECK_FALSE(fits_field_bound(std::numeric_limits<std::uint64_t>::max())); // a length no buffer could hold
}

TEST_CASE("keychain constraint text: a whole policy text is a pair, one over the bound marks the constraint cut and never reads as no policy",
          "[keychain][agent][cert_store]") {
    using yuzu::agent::detail::add_constraint_text;
    using yuzu::agent::detail::FieldText;
    std::vector<std::pair<std::string, std::string>> kv;
    CHECK_FALSE(add_constraint_text(kv, "policy", {})); // no string: nothing to add, nothing cut
    CHECK(kv.empty());
    CHECK_FALSE(add_constraint_text(kv, "policy_string", {FieldText::State::whole, "", 0})); // empty: no pair
    CHECK(kv.empty());
    CHECK_FALSE(add_constraint_text(kv, "policy", {FieldText::State::whole, "1.2.840.113635.100.1.3", 22}));
    REQUIRE(kv.size() == 1);
    CHECK(kv[0].first == "policy");
    CHECK(kv[0].second == "1.2.840.113635.100.1.3");
    CHECK(add_constraint_text(kv, "policy_string", {FieldText::State::over_bound, "", yuzu::agent::kMaxKeychainPiecedPropBytes + 1}));
    CHECK(kv.size() == 1); // the cut text is no pair: the flag is what says it was there
}

TEST_CASE("keychain list cut: a list asked for with a limit of cap + 1 uses at most cap entries and says it was cut",
          "[keychain][agent][cert_store]") {
    using yuzu::agent::kMaxKeychainPageCerts;
    using yuzu::agent::detail::cut_list;
    constexpr std::size_t cap = kMaxKeychainPageCerts;
    // under the cap and at it: every entry is used and the list is whole
    for (const std::size_t found : {std::size_t{0}, std::size_t{1}, cap - 1, cap}) {
        INFO("found " << found);
        CHECK(cut_list(found, cap).used == found);
        CHECK_FALSE(cut_list(found, cap).cut);
    }
    // the one entry past the cap, the only one the OS is asked for: cap are used and the cut is told
    CHECK(cut_list(cap + 1, cap).used == cap);
    CHECK(cut_list(cap + 1, cap).cut);
    // a list the OS built longer than asked is still cut at the cap
    CHECK(cut_list(cap * 3, cap).used == cap);
    CHECK(cut_list(cap * 3, cap).cut);
    CHECK(cut_list(1, 0).cut); // no room at all: nothing is used
    CHECK(cut_list(1, 0).used == 0);
}

TEST_CASE("keychain key association: a hash the key list holds is present; one it lacks is none only on a whole list",
          "[keychain][agent][cert_store]") {
    using yuzu::agent::KeychainKeyAssociation;
    using yuzu::agent::detail::key_association_of;
    using yuzu::agent::detail::KeyListAnswer;
    for (const KeyListAnswer list : {KeyListAnswer::failed, KeyListAnswer::cut, KeyListAnswer::whole}) {
        INFO("list " << static_cast<int>(list));
        // a hash found in the keys read is present, whatever else the list did
        CHECK(key_association_of(list, true, true) == KeychainKeyAssociation::present);
        // a certificate with no public key hash cannot be matched against any list
        CHECK(key_association_of(list, false, false) == KeychainKeyAssociation::unknown);
    }
    CHECK(key_association_of(KeyListAnswer::whole, true, false) == KeychainKeyAssociation::none);
    // a cut list or one that could not be read says nothing about the keys it did not reach: never none
    CHECK(key_association_of(KeyListAnswer::cut, true, false) == KeychainKeyAssociation::unknown);
    CHECK(key_association_of(KeyListAnswer::failed, true, false) == KeychainKeyAssociation::unknown);
}

TEST_CASE("the discover reads return the injected answer", "[keychain][agent][cert_store]") {
    const auto page = yuzu::agent::read_keychain_page_bounded_for_test(5000ms, [] {
        KeychainPage p;
        p.status = yuzu::agent::BoundedStatus::Completed;
        p.keychain = KeychainReadStatus::Completed;
        p.more = true;
        KeychainItem it;
        it.id = "x";
        it.label = "Label";
        it.key_association = yuzu::agent::KeychainKeyAssociation::present;
        p.items.push_back(it);
        return p;
    });
    REQUIRE(page.status == yuzu::agent::BoundedStatus::Completed);
    CHECK(page.more);
    REQUIRE(page.items.size() == 1);
    CHECK(page.items[0].label == "Label");
    const auto list = yuzu::agent::read_keychain_search_list_bounded_for_test(5000ms, [] {
        KeychainList l;
        l.status = yuzu::agent::BoundedStatus::Completed;
        l.paths = {"/Library/Keychains/System.keychain"};
        return l;
    });
    CHECK(list.paths.size() == 1);
    const auto trust = yuzu::agent::read_trust_settings_page_bounded_for_test(5000ms, [] {
        TrustSettingsRead t;
        t.status = yuzu::agent::BoundedStatus::Completed;
        t.items.push_back({});
        return t;
    });
    CHECK(trust.items.size() == 1);
}

TEST_CASE("a never-returning keychain page read times out, then Abandoned without a worker, then recovers",
          "[keychain][agent][cert_store]") {
    check_slot_cycle<KeychainPage>([](std::chrono::milliseconds d, const std::function<KeychainPage()>& f) {
        return yuzu::agent::read_keychain_page_bounded_for_test(d, f);
    });
}

TEST_CASE("a never-returning keychain search list read times out, then Abandoned without a worker, then recovers",
          "[keychain][agent][cert_store]") {
    check_slot_cycle<KeychainList>([](std::chrono::milliseconds d, const std::function<KeychainList()>& f) {
        return yuzu::agent::read_keychain_search_list_bounded_for_test(d, f);
    });
}

TEST_CASE("a never-returning trust settings read times out, then Abandoned without a worker, then recovers",
          "[keychain][agent][cert_store]") {
    check_slot_cycle<TrustSettingsRead>([](std::chrono::milliseconds d, const std::function<TrustSettingsRead()>& f) {
        return yuzu::agent::read_trust_settings_page_bounded_for_test(d, f);
    });
}

TEST_CASE("a hung keychain page read does not change what the search list and trust settings reads answer",
          "[keychain][agent][cert_store]") {
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    yuzu::test::ScopeExit opener{release};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    const std::function<KeychainPage()> stalled = [opened = gate.get_future().share(), entered] {
        entered->set_value();
        opened.wait();
        return KeychainPage{};
    };
    CHECK(yuzu::agent::read_keychain_page_bounded_for_test(200ms, stalled).status ==
          yuzu::agent::BoundedStatus::TimedOut);
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);
    // the page slot is abandoned; the other two slots answer their own readers
    const auto list = yuzu::agent::read_keychain_search_list_bounded_for_test(5000ms, [] {
        KeychainList l;
        l.status = yuzu::agent::BoundedStatus::Completed;
        l.paths = {"p"};
        return l;
    });
    CHECK(list.status == yuzu::agent::BoundedStatus::Completed);
    CHECK(list.paths == std::vector<std::string>{"p"});
    const auto trust = yuzu::agent::read_trust_settings_page_bounded_for_test(5000ms, [] {
        TrustSettingsRead t;
        t.status = yuzu::agent::BoundedStatus::Completed;
        t.detail = "mine";
        return t;
    });
    CHECK(trust.status == yuzu::agent::BoundedStatus::Completed);
    CHECK(trust.detail == "mine");
    CHECK(yuzu::agent::read_keychain_page_bounded_for_test(5000ms, [] { return KeychainPage{}; }).status ==
          yuzu::agent::BoundedStatus::Abandoned);
    release();
    CHECK(yuzu::test::spin_until([] {
        return yuzu::agent::read_keychain_page_bounded_for_test(5000ms, [] { return KeychainPage{}; }).status ==
               yuzu::agent::BoundedStatus::Completed;
    }));
}

TEST_CASE("a trust settings dictionary flattens to canonical text and an empty array is trusted for all",
          "[keychain][agent][cert_store]") {
    using KV = std::vector<std::pair<std::string, std::string>>;
    using yuzu::agent::detail::flatten_trust_constraint;
    using yuzu::agent::detail::flatten_trust_settings;
    // alphabetical keys, whatever the order read
    CHECK(flatten_trust_constraint(KV{{"result", "1"}, {"policy", "1.2.840.113635.100.1.3"}, {"key_usage", "2"}}) ==
          "key_usage=2;policy=1.2.840.113635.100.1.3;result=1");
    // the separators in a value are escaped, so the text reads back unambiguously
    CHECK(flatten_trust_constraint(KV{{"policy_string", "a;b=c%d"}}) == "policy_string=a%3Bb%3Dc%25d");
    CHECK(flatten_trust_constraint(KV{}) == "");
    // one text per dictionary, in the order given; an empty array is trusted for all
    const auto two = flatten_trust_settings({KV{{"result", "1"}}, KV{{"result", "3"}, {"allowed_error", "-67901"}}});
    CHECK(two == std::vector<std::string>{"result=1", "allowed_error=-67901;result=3"});
    CHECK(flatten_trust_settings({}) == std::vector<std::string>{"trusted_for_all"});
    // a text over the bound is cut at a pair boundary and says so
    bool cut = false;
    KV big;
    for (int i = 0; i < 50; ++i)
        big.emplace_back("k" + std::string(i < 10 ? "0" : "") + std::to_string(i), std::string(100000, 'v'));
    const std::string text = flatten_trust_constraint(big, &cut);
    CHECK(cut);
    CHECK(text.size() <= yuzu::agent::kMaxKeychainPiecedPropBytes);
    CHECK(text.starts_with("k00="));
    CHECK(text.back() == 'v');
    // the bound is on the text: a pair that fills it alone is whole (the first pair has no `;` before it), one octet more is cut
    constexpr std::size_t kCeiling = yuzu::agent::kMaxKeychainPiecedPropBytes;
    cut = false;
    const std::string exact = flatten_trust_constraint(KV{{"k", std::string(kCeiling - 2, 'v')}}, &cut);
    CHECK_FALSE(cut);
    CHECK(exact.size() == kCeiling);
    cut = false;
    CHECK(flatten_trust_constraint(KV{{"k", std::string(kCeiling - 1, 'v')}}, &cut).empty());
    CHECK(cut);
    // the second pair is charged its `;`: two pairs that fill the bound exactly are whole, one octet more drops the second
    cut = false;
    const std::string both = flatten_trust_constraint(KV{{"a", std::string(1000, 'v')}, {"b", std::string(kCeiling - 1000 - 5, 'v')}}, &cut);
    CHECK_FALSE(cut);
    CHECK(both.size() == kCeiling);
    cut = false;
    const std::string first_only = flatten_trust_constraint(KV{{"a", std::string(1000, 'v')}, {"b", std::string(kCeiling - 1000 - 4, 'v')}}, &cut);
    CHECK(cut);
    CHECK(first_only == "a=" + std::string(1000, 'v'));
}

TEST_CASE("keychain text rule: a text up to 64 KiB is always kept, a longer one while the certificate's long texts fit 4 MiB",
          "[keychain][agent][cert_store]") {
    using yuzu::agent::keychain_text_kept;
    constexpr std::uint64_t kShort = yuzu::agent::kMaxTrustConstraintBytes;
    constexpr std::uint64_t kCeiling = yuzu::agent::kMaxKeychainPiecedPropBytes;
    CHECK(kCeiling == 4u * 1024 * 1024);
    CHECK(keychain_text_kept(kShort, 0));
    CHECK(keychain_text_kept(kShort, kCeiling));                // a short text spends nothing
    CHECK(keychain_text_kept(kShort + 1, 0));                   // 64 KiB + 1
    CHECK(keychain_text_kept(kCeiling, 0));                     // the whole ceiling in one text
    CHECK_FALSE(keychain_text_kept(kCeiling + 1, 0));
    CHECK(keychain_text_kept(kShort + 1, kCeiling - kShort - 1));
    CHECK_FALSE(keychain_text_kept(kShort + 1, kCeiling - kShort));
    CHECK_FALSE(keychain_text_kept(kShort + 1, kCeiling + 5));  // no subtraction wraps
}

TEST_CASE("keychain constraint texts: long ones are kept while they fit the ceiling together and the rest are left out, cut told",
          "[keychain][agent][cert_store]") {
    using yuzu::agent::detail::flatten_trust_settings;
    using KV = std::vector<std::pair<std::string, std::string>>;
    const auto dict = [](std::size_t n) { return KV{{"policy_string", std::string(n, 'x')}}; };
    const std::size_t half = yuzu::agent::kMaxKeychainPiecedPropBytes / 2 - 100;
    bool cut = false;
    const auto fits = flatten_trust_settings({dict(half), dict(half)}, &cut);
    CHECK(fits.size() == 2);
    CHECK_FALSE(cut);
    const auto over = flatten_trust_settings({dict(half), dict(half), dict(half), KV{{"result", "1"}}}, &cut);
    REQUIRE(over.size() == 3); // the third long text is left out; the short one after it is kept
    CHECK(over[2] == "result=1");
    CHECK(cut);
    // one long text of 64 KiB + a few bytes is whole and inline-sized texts spend nothing
    cut = false;
    const auto one = flatten_trust_settings({dict(yuzu::agent::kMaxTrustConstraintBytes), dict(yuzu::agent::kMaxTrustConstraintBytes)}, &cut);
    CHECK(one.size() == 2);
    CHECK_FALSE(cut);
}

#if defined(__APPLE__) && defined(YUZU_HAVE_SECURITY_FRAMEWORK)

TEST_CASE("the shipped macOS reads answer: the search list, a page of the system roots, the trust settings",
          "[keychain][agent][cert_store]") {
    const auto list = yuzu::agent::read_keychain_search_list_bounded(yuzu::agent::kKeychainListDeadline);
    REQUIRE(list.status == yuzu::agent::BoundedStatus::Completed);
    CHECK(list.os_status == 0);
    CHECK(std::ranges::find(list.paths, "/Library/Keychains/System.keychain") != list.paths.end());

    const std::string roots = "/System/Library/Keychains/SystemRootCertificates.keychain";
    constexpr std::size_t kPageBudgetBytes = 1u << 24; // about the DER one page may carry (past its first item)
    // read the whole keychain through small pages: disjoint, in order, every id the hash of its bytes
    std::set<std::string> ids;
    std::string floor;
    std::size_t pages = 0;
    for (;;) {
        const auto page = yuzu::agent::read_keychain_page_bounded(roots, floor, 40, kPageBudgetBytes, "", 0,
                                                                  yuzu::agent::kKeychainPageDeadline);
        REQUIRE(page.status == yuzu::agent::BoundedStatus::Completed);
        REQUIRE(page.keychain == KeychainReadStatus::Completed);
        REQUIRE_FALSE(page.items.empty());
        CHECK(page.items.size() <= 40);
        ++pages;
        for (const auto& it : page.items) {
            CHECK(it.id > floor);
            CHECK(ids.insert(it.id).second);
            REQUIRE_FALSE(it.der.empty());
            CHECK(it.id == yuzu::shared::sha256_hex(std::string_view(reinterpret_cast<const char*>(it.der.data()),
                                                                     it.der.size())));
            CHECK(it.der_len == it.der.size());
            // the system root store holds no private keys: attributes say none, and nothing opened a key
            CHECK(it.key_association == yuzu::agent::KeychainKeyAssociation::none);
        }
        floor = page.items.back().id;
        if (!page.more)
            break;
    }
    CHECK(ids.size() > 40);
    CHECK(pages >= 2);

    // a keychain path that does not exist is an open failure, never an empty success
    const auto missing = yuzu::agent::read_keychain_page_bounded("/nonexistent/yuzu_test_missing.keychain", "", 40,
                                                                 1u << 20, "", 0, yuzu::agent::kKeychainPageDeadline);
    CHECK(missing.status == yuzu::agent::BoundedStatus::Completed);
    CHECK(missing.keychain != KeychainReadStatus::Completed);
    CHECK(missing.items.empty());

    for (const auto domain : {yuzu::agent::TrustDomain::System, yuzu::agent::TrustDomain::Admin}) {
        const auto trust =
            yuzu::agent::read_trust_settings_page_bounded(domain, "", 40, kPageBudgetBytes, "", 0, yuzu::agent::kTrustSettingsDeadline);
        REQUIRE(trust.status == yuzu::agent::BoundedStatus::Completed);
        CHECK(trust.os_status == 0);
        for (const auto& it : trust.items) {
            CHECK_FALSE(it.der.empty());
            if (!it.settings_unreadable)
                CHECK_FALSE(it.constraints.empty());
        }
    }
}

#endif
