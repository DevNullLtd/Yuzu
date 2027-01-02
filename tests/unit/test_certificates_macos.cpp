/**
 * test_certificates_macos.cpp -- pure vectors for the macOS keychain paths and the delete verdict
 * (macos_console_user.hpp) and the pure decisions of the certificates plugin's macOS shell
 * (certificates_macos_parsers.hpp).
 *
 * Everything here runs against fixture values -- no subprocess, no real console session, no macOS
 * required -- because the helpers are pure by design (same header-for-testability pattern as
 * installed_apps_inventory.hpp / test_installed_apps_inventory.cpp). Runs on EVERY host (incl.
 * MSVC), same as test_dex_macos.cpp.
 *
 * The pure helpers come from certificates_macos_parsers.hpp -- the SAME header certificates_plugin.cpp
 * includes -- so a production change cannot silently drift from the vectors meant to protect it.
 */

#include <catch2/catch_test_macros.hpp>

#include <certificates_macos_parsers.hpp> // the pure helpers the plugin shares with this test
#include <macos_console_user.hpp>

#include "scoped_env.hpp" // yuzu::test::ScopedEnv (the system/root keychain-path override vectors below)

#include <array>
#include <chrono>
#include <cstdlib>
#include <ctime>
#include <format>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>

using namespace yuzu::macos;
using namespace yuzu::certificates_macos;

// ── Keychain path mapping ─────────────────────────────────────────────────────

TEST_CASE("system_keychain_path and root_keychain_path are the fixed system paths",
         "[certificates][macos]") {
    CHECK(system_keychain_path() == "/Library/Keychains/System.keychain");
    CHECK(root_keychain_path() ==
         "/System/Library/Keychains/SystemRootCertificates.keychain");
}

// The test-only injection seams: the system and root keychain paths the macOS
// discover read opens, exercised here at the PURE, cross-platform accessor level
// (no Security.framework, no real environment dependency beyond the env var
// itself). A relative override value is deliberately ignored rather than joined
// against some implicit base: the result goes straight to a keychain-path
// parameter with no path-resolution step of its own, so a relative override
// would silently resolve against the daemon's cwd -- exactly the class of bug
// is_valid_home_dir's own comment above already rejects for the login-keychain
// path.
TEST_CASE("system/root keychain overrides redirect the discover read",
         "[certificates][macos]") {
    SECTION("SYSTEM override redirects system_keychain_path()") {
        yuzu::test::ScopedEnv env("YUZU_CERTIFICATES_SYSTEM_KEYCHAIN_PATH_OVERRIDE",
                                  "/tmp/yuzu_test_override.keychain");
        CHECK(system_keychain_path() == "/tmp/yuzu_test_override.keychain");
    }
    SECTION("ROOT override redirects root_keychain_path()") {
        yuzu::test::ScopedEnv env("YUZU_CERTIFICATES_ROOT_KEYCHAIN_PATH_OVERRIDE",
                                  "/tmp/yuzu_test_override.keychain");
        CHECK(root_keychain_path() == "/tmp/yuzu_test_override.keychain");
    }
    SECTION("a RELATIVE override value is ignored -- the literal path is kept") {
        yuzu::test::ScopedEnv sys_env("YUZU_CERTIFICATES_SYSTEM_KEYCHAIN_PATH_OVERRIDE",
                                      "x.keychain");
        yuzu::test::ScopedEnv root_env("YUZU_CERTIFICATES_ROOT_KEYCHAIN_PATH_OVERRIDE",
                                       "x.keychain");
        CHECK(system_keychain_path() == "/Library/Keychains/System.keychain");
        CHECK(root_keychain_path() ==
             "/System/Library/Keychains/SystemRootCertificates.keychain");
    }
}

TEST_CASE("login_keychain_path builds the keychain path from a resolved home directory",
         "[certificates][macos]") {
    // Since #3406 the caller resolves the account's home in-process
    // (getpwnam_r -- the same lookup the shell's former `~username`
    // expansion performed) and this is a plain absolute-path join; a
    // non-standard (relocated/mobile/network) home passes through verbatim.
    CHECK(login_keychain_path("/Users/alice") ==
         "/Users/alice/Library/Keychains/login.keychain-db");
    CHECK(login_keychain_path("/Volumes/Homes/bob.smith") ==
         "/Volumes/Homes/bob.smith/Library/Keychains/login.keychain-db");
}

TEST_CASE("login_keychain_path fails closed on a home directory it would reject",
         "[certificates][macos]") {
    // The function returns std::optional and re-checks is_valid_home_dir
    // itself, so it can never hand back a path built from a rejected value
    // -- matching every other guard in this header. The relative case is the
    // one that matters: #3406 changed this function's parameter MEANING from
    // a username to a home directory without changing its type, so a stale
    // caller passing "alice" would otherwise have silently produced the
    // RELATIVE path "alice/Library/Keychains/login.keychain-db", resolved
    // against the daemon's own cwd.
    CHECK_FALSE(login_keychain_path("").has_value());
    CHECK_FALSE(login_keychain_path("alice").has_value());
    CHECK_FALSE(login_keychain_path("Users/alice").has_value());
    CHECK_FALSE(login_keychain_path("~alice").has_value());
}

TEST_CASE("is_valid_home_dir accepts absolute paths only", "[certificates][macos]") {
    CHECK(is_valid_home_dir("/Users/alice"));
    CHECK(is_valid_home_dir("/var/empty"));
    CHECK_FALSE(is_valid_home_dir(""));
    CHECK_FALSE(is_valid_home_dir("Users/alice"));   // relative -- would resolve vs daemon cwd
    CHECK_FALSE(is_valid_home_dir("~alice"));         // literal tilde is NOT a home directory
}

// ── classify_delete_verdict (rc + still-present -> verdict) ─────────────────
//
// The tri-state post-delete verdict delete_keychain_item (certificates_delete.hpp)
// maps to a reason, exercised here with fixture int/optional<bool> inputs -- no
// `security` subprocess, no real keychain. The first argument is the raw exit
// code (run_bounded_checked's `exit_code` field), not a pre-collapsed bool, so
// representative nonzero values and the -1 spawn-failure/abnormal-termination
// sentinel are exercised directly.

TEST_CASE("classify_delete_verdict: a failed delete command is always kCommandFailed",
         "[certificates][macos]") {
    // still_present is meaningless when the delete command itself never
    // succeeded -- a real caller never populates it in that case, but the
    // classifier must still be safe (and consistent) if it somehow is.
    CHECK(classify_delete_verdict(-1, std::nullopt) ==
         DeleteVerdict::kCommandFailed); // spawn failure / abnormal termination
    CHECK(classify_delete_verdict(1, std::nullopt) ==
         DeleteVerdict::kCommandFailed); // representative nonzero POSIX exit
    CHECK(classify_delete_verdict(1, true) == DeleteVerdict::kCommandFailed);
    CHECK(classify_delete_verdict(-1, false) == DeleteVerdict::kCommandFailed);
}

TEST_CASE("classify_delete_verdict: rc==0 but the verify re-enumeration couldn't read the "
         "keychain -> kVerifyUnreadable, never kDeleted",
         "[certificates][macos]") {
    // The exact false-success gap this package exists to close: a zero
    // exit status alone must never be reported as "deleted" -- an
    // unreadable keychain proves nothing about whether the certificate is
    // actually gone.
    CHECK(classify_delete_verdict(0, std::nullopt) == DeleteVerdict::kVerifyUnreadable);
}

TEST_CASE("classify_delete_verdict: rc==0 but the certificate is still present -> kStillPresent",
         "[certificates][macos]") {
    CHECK(classify_delete_verdict(0, true) == DeleteVerdict::kStillPresent);
}

TEST_CASE("classify_delete_verdict: rc==0 and the certificate is proven absent -> kDeleted",
         "[certificates][macos]") {
    CHECK(classify_delete_verdict(0, false) == DeleteVerdict::kDeleted);
}

// ── is_usable_capture (fix-round finding FP-CERTS-05) ────────────────────────
//
// The gate for whether a completed run_bounded_subprocess call is trustworthy
// enough to read at all. A cleanly-captured (not killed, not truncated) run
// that still exited nonzero is not a complete, trustworthy capture.

TEST_CASE("is_usable_capture: only a clean, complete, exit-0 run is usable",
         "[certificates][macos]") {
    CHECK(is_usable_capture(/*tool_ran=*/true, /*timed_out=*/false, /*output_truncated=*/false,
                            /*exit_code=*/0));
}

TEST_CASE("is_usable_capture: rejects exec failure, timeout, truncation, and a nonzero exit",
         "[certificates][macos]") {
    CHECK_FALSE(is_usable_capture(false, false, false, 0)); // exec itself failed
    CHECK_FALSE(is_usable_capture(true, true, false, 0));   // killed at its deadline
    CHECK_FALSE(is_usable_capture(true, false, true, 0));   // capture hit the runner's cap
    // FP-CERTS-05: fully captured, not timed out, not truncated -- but the
    // process still exited nonzero.
    CHECK_FALSE(is_usable_capture(true, false, false, 1));
}

// ── clamp_to_action_budget (fix-round finding FP-CERTS-03) ──────────────────
//
// Every macOS cert subprocess receives min(its own per-call cap, the whole
// action's remaining budget) rather than its own full independent deadline:
// a keychain-level `security` read that took the FULL kKeychainReadDeadline
// regardless of budget already spent would let a single call run to roughly
// 100s in the worst case.

TEST_CASE("clamp_to_action_budget: plenty of budget remaining returns the per-call cap unchanged",
         "[certificates][macos]") {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    CHECK(clamp_to_action_budget(deadline, std::chrono::milliseconds(5000)) ==
         std::chrono::milliseconds(5000));
}

TEST_CASE("clamp_to_action_budget: an already-exhausted budget returns zero, never negative",
         "[certificates][macos]") {
    auto deadline = std::chrono::steady_clock::now() - std::chrono::seconds(1);
    CHECK(clamp_to_action_budget(deadline, std::chrono::milliseconds(5000)) ==
         std::chrono::milliseconds::zero());
}

TEST_CASE("clamp_to_action_budget: less budget remaining than the per-call cap clamps down to "
         "the budget",
         "[certificates][macos]") {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(200);
    auto clamped = clamp_to_action_budget(deadline, std::chrono::milliseconds(5000));
    CHECK(clamped > std::chrono::milliseconds::zero());
    CHECK(clamped <= std::chrono::milliseconds(200));
}

// ── capture_failure_detail ──────────────────────────────────────────────────
// Pure mapping helper, no keychain or process required.

TEST_CASE("capture_failure_detail: each termination reason and the spawn/output-truncation "
         "cases map to their own detail text",
         "[certificates][macos]") {
    using yuzu::certificates_macos::capture_failure_detail;

    // Never spawned pre-empts everything else.
    CHECK(capture_failure_detail(false, false, false, 0, "spawn_error") == "spawn failed");

    // Deadline/timeout pre-empts the raw termination reason.
    CHECK(capture_failure_detail(true, false, false, -1, "deadline") == "killed at deadline");
    CHECK(capture_failure_detail(true, true, false, -1, "exited") == "killed at deadline");

    CHECK(capture_failure_detail(true, false, false, -1, "cancelled") == "cancelled");
    CHECK(capture_failure_detail(true, false, false, -1, "line_limit") ==
          "output truncated (line limit)");
    CHECK(capture_failure_detail(true, false, true, 0, "exited") == "output truncated");
    CHECK(capture_failure_detail(true, false, false, -1, "signaled") == "killed by signal");
    CHECK(capture_failure_detail(true, false, false, 7, "exited") == "exit 7");

    // A usable capture (is_usable_capture's positive case) has no detail.
    CHECK(capture_failure_detail(true, false, false, 0, "exited").empty());
}
