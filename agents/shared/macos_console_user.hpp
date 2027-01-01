#pragma once

// macos_console_user.hpp -- shared macOS helpers: the keychain paths the certificates plugin reads and deletes
// from (the system and root stores, and an account's login keychain under its home directory), the console
// user's login name (console_user(), used by the users plugin) and the verdict of a certificate delete.
//
// Everything but console_user() is pure (string validation and formatting, no subprocess, no platform API), so
// tests/unit/test_certificates_macos.cpp exercises it on every host.

#include <cstdlib>
#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <memory>
#include <type_traits>

// SystemConfiguration is pulled in ONLY for console_user() below, and ONLY when the
// consuming plugin's meson defines YUZU_HAVE_SYSTEMCONFIGURATION (users plugin does; the
// certificates plugin does NOT -> it stays framework-free and console_user() compiles to the
// std::nullopt fallback there, which it never calls).
#if defined(__APPLE__) && defined(YUZU_HAVE_SYSTEMCONFIGURATION)
#include <CoreFoundation/CoreFoundation.h>
#include <SystemConfiguration/SystemConfiguration.h>
#endif

namespace yuzu::macos {

// ── Store -> keychain mapping ────────────────────────────────────────────────

// Named kDefault* (not kSystemKeychainPath) -- that identifier collides with
// a macro of the same name in Security/cssmapple.h
// (kSystemKeychainPath == kSystemKeychainDir kSystemKeychainName), which
// mangles this declaration wherever both headers are visible.
inline constexpr const char* kDefaultSystemKeychainPath = "/Library/Keychains/System.keychain";
inline constexpr const char* kRootKeychainPath =
    "/System/Library/Keychains/SystemRootCertificates.keychain";

// Test-only overrides (#4374), mirroring the YUZU_KEYCHAIN_PROBE_PATH hidden-
// probe precedent (tests/unit/test_keychain_read.cpp:332-336): read per call
// by design (never cached), so a single test process can point successive
// dispatches at different fixtures. Consulted by the macOS discover read
// (certificates_discover_macos.cpp). A relative value is ignored, never
// resolved against the daemon cwd (same rule as is_valid_home_dir).
inline std::string system_keychain_path() {
    if (const char* override_path = std::getenv("YUZU_CERTIFICATES_SYSTEM_KEYCHAIN_PATH_OVERRIDE");
        override_path != nullptr && override_path[0] == '/') {
        return override_path;
    }
    return kDefaultSystemKeychainPath;
}

inline std::string root_keychain_path() {
    if (const char* override_path = std::getenv("YUZU_CERTIFICATES_ROOT_KEYCHAIN_PATH_OVERRIDE");
        override_path != nullptr && override_path[0] == '/') {
        return override_path;
    }
    return kRootKeychainPath;
}

// Guard for a caller-resolved home directory: absolute and non-empty. It rejects only values that could never
// be a macOS home directory, which would make a relative keychain path resolve against the process's own cwd.
inline bool is_valid_home_dir(std::string_view home_dir) {
    return !home_dir.empty() && home_dir.front() == '/';
}

// An account's login keychain path under its home directory, as the password database gives it. Returns
// std::nullopt, never a path built from a rejected value, when `home_dir` fails is_valid_home_dir.
inline std::optional<std::string> login_keychain_path(std::string_view home_dir) {
    if (!is_valid_home_dir(home_dir))
        return std::nullopt;
    return std::format("{}/Library/Keychains/login.keychain-db", home_dir);
}

// ── Console user (users plugin) ──────────────────────────────────────────────
// Returns the login name of the user currently at the console (the GUI/
// Aqua session), or std::nullopt if there isn't one -- nobody logged in,
// sitting at the loginwindow, or (defensively) reported as "root". Never
// fabricates a value: any failure to determine a real console user, or a
// build without SystemConfiguration, yields std::nullopt rather than a
// guess.
// saf3-1 (governance A0 fix round, NICE): unlike most of this header, a
// caller missing -DYUZU_HAVE_SYSTEMCONFIGURATION for this ONE function gets
// no build-time signal at all -- it compiles clean and console_user()
// silently returns nullopt forever, indistinguishable at the call site from
// "genuinely no console user right now". Latent only today (the sole
// caller, the users plugin, does define the macro) but worth knowing before
// adding a second caller: verify the macro reaches your TU, don't assume a
// missing definition would be loud.
inline std::optional<std::string> console_user() {
#if defined(__APPLE__) && defined(YUZU_HAVE_SYSTEMCONFIGURATION)
    // Own the CFStringRef via unique_ptr from the moment it's acquired so a
    // throw during std::string construction below (or any future addition
    // to this scope) still releases it -- CFRelease is not RAII-safe on its
    // own against C++ stack unwinding.
    struct CfStringReleaser {
        void operator()(CFStringRef value) const noexcept {
            if (value)
                CFRelease(value);
        }
    };
    std::unique_ptr<std::remove_pointer_t<CFStringRef>, CfStringReleaser> name(
        SCDynamicStoreCopyConsoleUser(nullptr, nullptr, nullptr));
    if (!name)
        return std::nullopt;

    std::string result;
    CFIndex len = CFStringGetLength(name.get());
    if (len > 0) {
        CFIndex max_size = CFStringGetMaximumSizeForEncoding(len, kCFStringEncodingUTF8) + 1;
        std::string buf(static_cast<size_t>(max_size), '\0');
        if (CFStringGetCString(name.get(), buf.data(), max_size, kCFStringEncodingUTF8)) {
            result.assign(buf.c_str());
        }
    }

    if (result.empty() || result == "loginwindow" || result == "root")
        return std::nullopt;
    return result;
#else
    return std::nullopt;
#endif
}

// --- Appended for the certificates plugin's macOS delete path (#2274 DELETE half) ---
// `security delete-certificate` can exit 0 without the certificate actually
// being removed (ACL/SIP quirks, an unexpected keychain state), so the
// certificates plugin's macOS delete never trusts a zero exit status alone
// -- it re-enumerates the target keychain afterward and only reports
// "deleted" on a POSITIVELY-PROVEN absence (see delete_keychain_item() in
// certificates_delete.hpp). This enum + classifier factor that decision out
// of the bounded-runner-calling .cpp into a pure function the unit test can
// exercise with fixture int/optional<bool> inputs, without forking
// `security` -- same header-for-testability split as every other symbol in
// this file.

// The four possible outcomes of a macOS certificate delete whose target
// the lookup already found (an occurrence that is not found is refused
// before a delete is attempted -- this classifier only covers what happens
// once `security delete-certificate` has actually been run).
enum class DeleteVerdict {
    // The delete subprocess itself did not exit 0 (WEXITSTATUS != 0, or it
    // could not be spawned at all) -- an operational failure. Never
    // "deleted", never "absent": a failing command proves nothing about
    // the certificate's presence.
    kCommandFailed,
    // The delete subprocess exited 0, but the post-delete re-enumeration
    // used to verify the outcome could not read the target keychain at all
    // (locked, permission denied, missing, a `security` failure, ...). An
    // unreadable keychain MUST NOT be reported as "absent"/"deleted".
    kVerifyUnreadable,
    // The delete subprocess exited 0, AND the post-delete re-enumeration
    // successfully read the keychain but still found the thumbprint --
    // exactly the false-success this package exists to catch.
    kStillPresent,
    // The delete subprocess exited 0, AND the post-delete re-enumeration
    // positively proved the thumbprint is gone. The only verdict that may
    // report a completed delete.
    kDeleted,
};

// Pure decision: did the delete command exit 0 (`delete_exit_code`, from
// run_bounded_checked's CheckedCommandResult::exit_code -- itself copied
// from run_bounded_subprocess's SubprocessResult when the child actually
// ran; 0 for a clean successful exit, a positive POSIX exit code for a
// clean failure, or -1 if the child could not be spawned (exec failure) or
// did not exit normally (signaled -- e.g. killed at the deadline/cancel)),
// and -- ONLY when it did -- did the post-delete re-enumeration succeed in
// reading the keychain, and if so was the thumbprint still present
// (`still_present`)?
//
// Takes the raw exit code rather than a pre-collapsed bool so this pure
// decision is directly fixture-testable against representative rc values
// (zero, a representative nonzero exit, and the -1 exec-failure/signal-kill
// sentinel) without needing to fork a real subprocess to reach them. The
// WIFEXITED/WEXITSTATUS extraction itself deliberately stays in
// subprocess_runner.cpp (agents/core/src/subprocess_runner.cpp): those
// macros are POSIX-only (<sys/wait.h>), so they cannot live in this header,
// which is framework-free by design and compiles on every host including
// MSVC (see the file banner and test_certificates_macos.cpp's own doc
// comment).
//
// `still_present` is std::nullopt in exactly one situation: the delete
// succeeded (`delete_exit_code == 0`) but the verification re-enumeration
// itself could not read the target keychain. When `delete_exit_code != 0`
// the delete already failed outright, so no re-enumeration should have
// been attempted and `still_present` is ignored regardless of what it
// holds.
inline DeleteVerdict classify_delete_verdict(int delete_exit_code,
                                              std::optional<bool> still_present) {
    if (delete_exit_code != 0)
        return DeleteVerdict::kCommandFailed;
    if (!still_present.has_value())
        return DeleteVerdict::kVerifyUnreadable;
    return *still_present ? DeleteVerdict::kStillPresent : DeleteVerdict::kDeleted;
}

} // namespace yuzu::macos
