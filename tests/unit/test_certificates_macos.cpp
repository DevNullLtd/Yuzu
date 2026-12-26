/**
 * test_certificates_macos.cpp -- pure parse/validate/mapping vectors for the
 * certificates plugin's macOS login-keychain support (macos_console_user.hpp)
 * and the pure decisions of its macOS shell (certificates_macos_parsers.hpp).
 *
 * Everything here runs against fixture strings -- no `stat`/`id`/`launchctl`/
 * `sudo`/`security` subprocess, no real console session, no macOS required --
 * because the helpers are pure by design (same header-for-testability pattern
 * as installed_apps_inventory.hpp / test_installed_apps_inventory.cpp). Runs
 * on EVERY host (incl. MSVC), same as test_dex_macos.cpp.
 *
 * The injection-guard vectors (is_valid_username / is_valid_uid /
 * is_valid_home_dir / build_login_keychain_read_argv) are the load-bearing
 * ones: every value macos_console_user.hpp validates ends up in a
 * bounded-subprocess argv element in certificates_plugin.cpp (pre-split, no
 * shell), so "rejects an unsafe value" here is a direct proxy for "never runs
 * an attacker-influenced command."
 *
 * The pure helpers come from certificates_macos_parsers.hpp -- the SAME header
 * certificates_plugin.cpp includes -- so a production change cannot silently
 * drift from the vectors meant to protect it.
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
#include <vector>

using namespace yuzu::macos;
using namespace yuzu::certificates_macos;

// ── parse_console_user_output ────────────────────────────────────────────────

TEST_CASE("parse_console_user_output trims whitespace around the stat payload",
         "[certificates][macos]") {
    SECTION("trailing newline, the common `stat -f%Su` case") {
        CHECK(parse_console_user_output("alice\n") == "alice");
    }
    SECTION("trailing CRLF") {
        CHECK(parse_console_user_output("alice\r\n") == "alice");
    }
    SECTION("leading and trailing blanks") {
        CHECK(parse_console_user_output("  alice  \n") == "alice");
    }
    SECTION("already-clean input is left alone") {
        CHECK(parse_console_user_output("alice") == "alice");
    }
    SECTION("empty input stays empty") {
        CHECK(parse_console_user_output("").empty());
    }
    SECTION("whitespace-only input becomes empty") {
        CHECK(parse_console_user_output("  \n\t ").empty());
    }
    SECTION("the no-console-user sentinel round-trips unchanged") {
        CHECK(parse_console_user_output("root\n") == "root");
    }
}

// ── is_no_console_user ───────────────────────────────────────────────────────

TEST_CASE("is_no_console_user identifies the login-window / headless sentinel",
         "[certificates][macos]") {
    CHECK(is_no_console_user("root"));
    CHECK(is_no_console_user(""));
    CHECK_FALSE(is_no_console_user("alice"));
    CHECK_FALSE(is_no_console_user("rootuser")); // exact match only, not a prefix
    CHECK_FALSE(is_no_console_user("toor"));
    // Case-sensitive by design: `stat -f%Su` always emits lowercase "root"
    // for the sentinel, so a literal "Root" is (if unusual) a real username,
    // not the no-session marker.
    CHECK_FALSE(is_no_console_user("Root"));
}

// ── is_valid_username (shell-injection guard) ────────────────────────────────

TEST_CASE("is_valid_username accepts the safe-identifier allowlist",
         "[certificates][macos]") {
    CHECK(is_valid_username("alice"));
    CHECK(is_valid_username("alice.smith"));
    CHECK(is_valid_username("alice_smith-2"));
    CHECK(is_valid_username("ALICE123"));
    // Syntactically valid as an identifier -- is_no_console_user is the
    // separate, semantic "no session" check; the two are orthogonal.
    CHECK(is_valid_username("root"));
}

TEST_CASE("is_valid_username rejects empty and shell-metacharacter input",
         "[certificates][macos]") {
    CHECK_FALSE(is_valid_username(""));
    CHECK_FALSE(is_valid_username("alice; rm -rf /"));
    CHECK_FALSE(is_valid_username("alice`whoami`"));
    CHECK_FALSE(is_valid_username("$(whoami)"));
    CHECK_FALSE(is_valid_username("alice space"));
    CHECK_FALSE(is_valid_username("alice\"quote"));
    CHECK_FALSE(is_valid_username("alice'quote"));
    CHECK_FALSE(is_valid_username("alice|pipe"));
    CHECK_FALSE(is_valid_username("alice&bg"));
    CHECK_FALSE(is_valid_username("../../etc/passwd"));
    CHECK_FALSE(is_valid_username("alice/bob"));
    CHECK_FALSE(is_valid_username("alice\nbob"));
    CHECK_FALSE(is_valid_username("alice\tbob"));
}

TEST_CASE("is_valid_username rejects option-like leading characters",
         "[certificates][macos]") {
    // A leading '-' would let the value be misread as one of a downstream
    // tool's own flags rather than an account name -- argument injection,
    // distinct from the shell-metacharacter checks above. Today the value
    // lands in `sudo -n -u <username>`; it formerly also reached
    // `id -u <username>` (that spawn was retired in #3406).
    CHECK_FALSE(is_valid_username("-G"));
    CHECK_FALSE(is_valid_username("--help"));
    CHECK_FALSE(is_valid_username("-a"));
    // A leading '.' is syntactically in the per-character allowlist but is
    // never how a real macOS account name starts; excluded defensively too.
    CHECK_FALSE(is_valid_username(".hidden"));
    // A non-leading '-' or '.' is still fine.
    CHECK(is_valid_username("a-b"));
    CHECK(is_valid_username("a.b"));
}

// ── is_valid_uid (shell-injection guard) ─────────────────────────────────────

TEST_CASE("is_valid_uid accepts numeric-only, non-empty input", "[certificates][macos]") {
    CHECK(is_valid_uid("501"));
    CHECK(is_valid_uid("0"));
    CHECK(is_valid_uid("1"));
    CHECK(is_valid_uid("4294967295"));
}

TEST_CASE("is_valid_uid rejects empty, non-numeric, and injection input",
         "[certificates][macos]") {
    CHECK_FALSE(is_valid_uid(""));
    CHECK_FALSE(is_valid_uid("abc"));
    CHECK_FALSE(is_valid_uid("50a"));
    CHECK_FALSE(is_valid_uid("-1"));
    CHECK_FALSE(is_valid_uid(" 501"));
    CHECK_FALSE(is_valid_uid("501 "));
    CHECK_FALSE(is_valid_uid("501; rm -rf /"));
    CHECK_FALSE(is_valid_uid("0x1F5"));
}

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

// ── build_login_keychain_read_argv (injection guard, #3406) ─────────────────

TEST_CASE("build_login_keychain_read_argv: caller already root -- no outer sudo hop",
         "[certificates][macos]") {
    // Mirrors sudo_argv.hpp's root-or-sudo idiom: today's shipped
    // LaunchDaemon runs as root, so `launchctl asuser` (which itself
    // requires root) needs no escalation -- only the inner drop to the
    // target console user does. The exact element split is load-bearing:
    // run_bounded_subprocess execs this vector directly, no shell, so
    // every flag/value must be its own element (no `2>/dev/null` -- the
    // runner's merge_stderr=false default already discards child stderr).
    // The `--` terminators are pinned here on purpose: ADR-3002 Decision 8
    // makes them the canonical privileged-argv form, and the dormant #1455
    // sudoers grant is written to match this exact token sequence -- so a
    // silent drop must fail a test, not a future root-only deployment.
    auto argv = build_login_keychain_read_argv("501", "alice", "/Users/alice",
                                               /*caller_is_root=*/true);
    CHECK(argv == std::vector<std::string>{
                     "/bin/launchctl", "asuser", "501", "/usr/bin/sudo", "-n", "-u", "alice", "--",
                     "/usr/bin/security", "find-certificate", "-a", "-p",
                     "/Users/alice/Library/Keychains/login.keychain-db"});
}

TEST_CASE("build_login_keychain_read_argv: non-root caller escalates via an outer sudo",
         "[certificates][macos]") {
    // The target `_yuzu` least-privilege account (#1455) is NOT root, so it
    // must sudo to root itself before launchctl asuser will admit it -- this
    // is exactly the command the sudoers handoff grant needs to cover.
    auto argv = build_login_keychain_read_argv("501", "alice", "/Users/alice",
                                               /*caller_is_root=*/false);
    CHECK(argv == std::vector<std::string>{
                     "/usr/bin/sudo", "-n", "--", "/bin/launchctl", "asuser", "501",
                     "/usr/bin/sudo", "-n", "-u", "alice", "--", "/usr/bin/security",
                     "find-certificate", "-a", "-p",
                     "/Users/alice/Library/Keychains/login.keychain-db"});
}

TEST_CASE("build_login_keychain_read_argv rejects an invalid uid", "[certificates][macos]") {
    CHECK(build_login_keychain_read_argv("abc", "alice", "/Users/alice", true).empty());
    CHECK(build_login_keychain_read_argv("", "alice", "/Users/alice", true).empty());
    CHECK(build_login_keychain_read_argv("501; rm -rf /", "alice", "/Users/alice", true).empty());
    // Invalid input is rejected the same way regardless of caller_is_root.
    CHECK(build_login_keychain_read_argv("abc", "alice", "/Users/alice", false).empty());
}

TEST_CASE("build_login_keychain_read_argv rejects an invalid username",
         "[certificates][macos]") {
    CHECK(build_login_keychain_read_argv("501", "alice; rm -rf /", "/Users/alice", true).empty());
    CHECK(build_login_keychain_read_argv("501", "", "/Users/alice", true).empty());
    CHECK(build_login_keychain_read_argv("501", "alice`whoami`", "/Users/alice", true).empty());
    CHECK(build_login_keychain_read_argv("501", "$(whoami)", "/Users/alice", true).empty());
    CHECK(build_login_keychain_read_argv("501", "alice space", "/Users/alice", true).empty());
    CHECK(build_login_keychain_read_argv("501", "-G", "/Users/alice", true).empty());
}

TEST_CASE("build_login_keychain_read_argv rejects an invalid home directory",
         "[certificates][macos]") {
    CHECK(build_login_keychain_read_argv("501", "alice", "", true).empty());
    CHECK(build_login_keychain_read_argv("501", "alice", "Users/alice", true).empty());
    CHECK(build_login_keychain_read_argv("501", "alice", "~alice", true).empty());
}

TEST_CASE("build_login_keychain_read_argv rejects when every input is invalid",
         "[certificates][macos]") {
    CHECK(build_login_keychain_read_argv("", "", "", true).empty());
    CHECK(build_login_keychain_read_argv("nope", "nope; rm -rf /", "relative", true).empty());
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
// Every macOS cert subprocess now receives min(its own per-call cap, the
// whole action's remaining budget) rather than its own full independent
// deadline -- before this fix round, list/details' 60s action_deadline was
// created only after console-user resolution had already run, and every
// later keychain-level `security` read still got the FULL kKeychainReadDeadline
// regardless of budget already spent, letting a single call run to roughly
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

// ── parse_console_user_output + is_valid_uid: FP-CERTS-01 regression ────────
//
// HISTORICAL as of #3406, kept deliberately. The uid no longer comes from an
// `/usr/bin/id -u` capture at all -- it is getpwnam_r's pw_uid, formatted
// in-process, so the trailing-newline shape below can no longer occur on the
// production path. This vector is retained because it pins the CONTRACT the
// fix established (is_valid_uid() rejects any non-digit, so any future
// captured-text uid source must be trimmed before validation), which is the
// property that would silently disable login-keychain reads again if a later
// change reintroduced one. It does NOT describe current production flow.

TEST_CASE("FP-CERTS-01 (historical): raw captured uid text with a trailing newline fails "
         "uid validation unless trimmed first",
         "[certificates][macos]") {
    const std::string raw_id_output = "501\n"; // shape of the retired `id -u alice` capture
    CHECK_FALSE(is_valid_uid(raw_id_output)); // the pre-fix bug: always rejected
    CHECK(is_valid_uid(parse_console_user_output(raw_id_output))); // the fix: trim first
    CHECK(parse_console_user_output(raw_id_output) == "501");
}

// ── classify_console_owner_recheck / capture_failure_detail ─────────────────
// Pure mapping helpers, no keychain/process/console session required.

TEST_CASE("classify_console_owner_recheck: same uid, resolved as decimal text -> kUnchanged",
         "[certificates][macos]") {
    using yuzu::certificates_macos::classify_console_owner_recheck;
    using yuzu::certificates_macos::ConsoleOwnerRecheck;

    CHECK(classify_console_owner_recheck(true, 501, "501") == ConsoleOwnerRecheck::kUnchanged);
    CHECK(classify_console_owner_recheck(true, 0, "0") == ConsoleOwnerRecheck::kUnchanged);
}

TEST_CASE("classify_console_owner_recheck: a different resolved uid -> kChanged",
         "[certificates][macos]") {
    CHECK(yuzu::certificates_macos::classify_console_owner_recheck(true, 502, "501") ==
          yuzu::certificates_macos::ConsoleOwnerRecheck::kChanged);
}

TEST_CASE("classify_console_owner_recheck: fails closed on a bad stat, empty, non-numeric, or "
         "overflowing resolved uid -- never kUnchanged",
         "[certificates][macos]") {
    using yuzu::certificates_macos::classify_console_owner_recheck;
    using yuzu::certificates_macos::ConsoleOwnerRecheck;

    CHECK(classify_console_owner_recheck(false, 0, "501") == ConsoleOwnerRecheck::kUnknown);
    CHECK(classify_console_owner_recheck(true, 501, "") == ConsoleOwnerRecheck::kUnknown);
    CHECK(classify_console_owner_recheck(true, 501, "5o1") == ConsoleOwnerRecheck::kUnknown);
    CHECK(classify_console_owner_recheck(true, 1, "99999999999999999999999") ==
          ConsoleOwnerRecheck::kUnknown);
}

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
