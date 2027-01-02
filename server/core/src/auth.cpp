#include <yuzu/server/auth.hpp>
#include <yuzu/server/auth_db.hpp>
#include <yuzu/log_token.hpp> // log_key_token: IdP-controlled values in sign-in log lines
#include <yuzu/metrics.hpp>

#include "oidc_principal.hpp" // oidc_principal_id — ADR-2001 §5 single principal-string builder
#include "saml_principal.hpp" // saml_principal_id — ADR-2001 PR4a single principal-string builder
#include "password_policy.hpp" // #5342 — the ONE local password length policy
#include "refusal_log_throttle.hpp" // one get_user_role store-error line a minute
#include "session_store.hpp"  // HA WS-1/1a — durable operator sessions (ADR-2002 §4)
#include "rbac_store.hpp"                // #4966: the last-Administrator guard (deactivate_account / set_local_role)
#include "credential_change_owner.hpp" // #5342 — the one-transaction credential change
#include "mfa_disable_owner.hpp"        // #6079 PR 2c: the one-transaction MFA factor clear

#include <spdlog/spdlog.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <format>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <optional>
#include <shared_mutex>
#include <sstream>
#include <stdexcept>

#ifdef _WIN32
// clang-format off
#include <windows.h>  // must precede bcrypt.h (provides NTSTATUS)
#include <bcrypt.h>
// clang-format on
#pragma comment(lib, "bcrypt.lib")
#include <shlobj.h>
#else
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <sys/stat.h> // umask()
#include <unistd.h>   // geteuid(), isatty()
#include <termios.h>  // F44: disable echo on the first-run password prompt
#endif

namespace yuzu::server::auth {

namespace {
// Interval-gated poll of the durable session write-generation (~1s
// cross-replica staleness bound, ADR-2002 §4). Matches the memory note's
// approved bound; sessions number in the tens so a global generation whose
// bump clears the whole cache is cheap.
constexpr std::int64_t kSessionGenRefreshMs = 1000;

// Bounded stale-serve window (the rbac_store pattern the ADR names, ADR-2002 §4).
// The validate-cache is trusted only within this window of the last SUCCESSFUL
// generation refresh; once a refresh outage exceeds it, a cache hit is no longer
// trusted (validate falls through to the authoritative store, failing closed to
// 401 while the store stays degraded) — so a revoked/demoted/elevated session
// cannot ride a stale cache up to its 8h absolute expiry during a PG brownout.
constexpr std::int64_t kSessionGenStaleServeBoundMs = 30'000; // 30s

// Defense-in-depth authored-width ceiling on a durable session's base lifetime
// (adversarial-review K1 / unhappy-path UP-12), mirroring is_elevated's
// kMaxElevationWindow. The authored lifetime is a fixed 8h (kSessionDuration) at
// every mint site; this bound is generous (7d) so every legitimate session passes
// while a corrupted far-future expires_at is REJECTED in derive_session_deadlines.
// Per the clock-guarded-retention rule's "per-store bound must exceed the store's
// own max legitimate horizon": 7d >> 8h. Not copied from another store's constant.
constexpr std::int64_t kMaxSessionLifetimeMs = 7LL * 24 * 3600 * 1000;

std::int64_t steady_now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

std::int64_t wall_now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

// Saturating (epoch_ms_to_time_point): a bare time_point{milliseconds{ms}} wraps for a large
// value on a nanosecond system_clock.
std::chrono::system_clock::time_point tp_from_ms(std::int64_t ms) {
    return epoch_ms_to_time_point(ms);
}

std::int64_t ms_from_tp(std::chrono::system_clock::time_point tp) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(tp.time_since_epoch()).count();
}
} // namespace

// ── Platform crypto ─────────────────────────────────────────────────────────

std::vector<uint8_t> AuthManager::random_bytes(std::size_t n) {
    std::vector<uint8_t> buf(n);
    random_fill(buf);
    return buf;
}

void AuthManager::random_fill(std::span<uint8_t> buf) {
    const auto n = buf.size();
#ifdef _WIN32
    auto status = BCryptGenRandom(nullptr, buf.data(), static_cast<ULONG>(n),
                                  BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (!BCRYPT_SUCCESS(status)) {
        throw std::runtime_error("BCryptGenRandom failed");
    }
#else
    if (RAND_bytes(buf.data(), static_cast<int>(n)) != 1) {
        throw std::runtime_error("RAND_bytes failed");
    }
#endif
}

std::string AuthManager::bytes_to_hex(const std::vector<uint8_t>& v) {
    std::string out;
    out.reserve(v.size() * 2);
    for (auto b : v) {
        char buf[3];
        std::snprintf(buf, sizeof(buf), "%02x", b);
        out.append(buf, 2);
    }
    return out;
}

std::vector<uint8_t> AuthManager::hex_to_bytes(const std::string& hex) {
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
        auto byte = static_cast<uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16));
        out.push_back(byte);
    }
    return out;
}

std::string AuthManager::pbkdf2_sha256(const std::string& password,
                                       const std::vector<uint8_t>& salt, int iterations) {
    constexpr int kKeyLen = 32; // SHA-256 output
    std::vector<uint8_t> derived(kKeyLen);

#ifdef _WIN32
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    auto status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr,
                                              BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (!BCRYPT_SUCCESS(status)) {
        throw std::runtime_error("BCryptOpenAlgorithmProvider failed");
    }

    status =
        BCryptDeriveKeyPBKDF2(hAlg, reinterpret_cast<PUCHAR>(const_cast<char*>(password.data())),
                              static_cast<ULONG>(password.size()), const_cast<PUCHAR>(salt.data()),
                              static_cast<ULONG>(salt.size()), static_cast<ULONGLONG>(iterations),
                              derived.data(), static_cast<ULONG>(derived.size()), 0);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    if (!BCRYPT_SUCCESS(status)) {
        throw std::runtime_error("BCryptDeriveKeyPBKDF2 failed");
    }
#else
    if (!PKCS5_PBKDF2_HMAC(password.c_str(), static_cast<int>(password.size()), salt.data(),
                           static_cast<int>(salt.size()), iterations, EVP_sha256(), kKeyLen,
                           derived.data())) {
        throw std::runtime_error("PKCS5_PBKDF2_HMAC failed");
    }
#endif

    return bytes_to_hex(derived);
}

// ── Helpers ─────────────────────────────────────────────────────────────────

std::string role_to_string(Role r) {
    return r == Role::admin ? "admin" : "user";
}

Role string_to_role(const std::string& s) {
    if (s == "admin")
        return Role::admin;
    if (s == "user")
        return Role::user;
    // #4072: role_to_string() only ever returns "admin" or "user", so anything else
    // is drift (a botched migration, a hand edit of auth.users.role, a corrupt cfg
    // line), never a legitimate value. It still floors to Role::user - failing safe,
    // never granting - but must not do so silently: a quiet demotion hides the
    // corruption. log_key_token (not log_token): the value is DB/file-sourced and is
    // logged inside quotes, so it must be length-capped and have control bytes and
    // Unicode line separators folded (CWE-117).
    spdlog::warn("string_to_role: unrecognized role value '{}' - resolving to Role::user "
                 "(fail-safe); check the stored role source (auth.users.role, a session row "
                 "or the legacy config file) for corruption or a migration gap",
                 ::yuzu::log_key_token(s));
    return Role::user;
}

std::filesystem::path default_config_path() {
#ifdef _WIN32
    return R"(C:\ProgramData\Yuzu\yuzu-server.cfg)";
#elif defined(__APPLE__)
    // Use per-user Application Support when not running as root. Gated on
    // euid (not just __APPLE__) for the same reason as default_cert_dir()
    // below: macOS sudo preserves $HOME by default, so an unqualified $HOME
    // fallback would send "sudo yuzu-server" to the invoking user's home
    // instead of the shared system config path.
    if (::geteuid() == 0)
        return "/etc/yuzu/yuzu-server.cfg";
    if (const char* home = std::getenv("HOME")) {
        return std::filesystem::path(home) / "Library/Application Support/Yuzu/yuzu-server.cfg";
    }
    return "/Library/Application Support/Yuzu/yuzu-server.cfg";
#else
    return "/etc/yuzu/yuzu-server.cfg";
#endif
}

std::filesystem::path default_cert_dir() {
#ifdef _WIN32
    return R"(C:\ProgramData\Yuzu\certs)";
#elif defined(__APPLE__)
    // Root keeps the shared /etc/yuzu/certs convention (matches Linux, matches
    // every doc/runbook/script that names it, and matches a packaged/privileged
    // install). A non-root run falls back to per-user Application Support, same
    // as default_config_path() above: /etc/yuzu is root-owned, so a native
    // macOS server run as a dev (start-UAT.sh, no --ca-dir) previously refused
    // to generate default-ca.pem / the secrets KEK with EACCES. Gating on euid
    // (not just __APPLE__) matters because macOS sudo preserves $HOME by
    // default (no -H) — an unqualified $HOME fallback would make "sudo
    // yuzu-server" write CA/KEK key material into the invoking user's home
    // instead of /etc/yuzu/certs.
    if (::geteuid() == 0)
        return "/etc/yuzu/certs";
    if (const char* home = std::getenv("HOME")) {
        return std::filesystem::path(home) / "Library/Application Support/Yuzu/certs";
    }
    return "/Library/Application Support/Yuzu/certs";
#else
    return "/etc/yuzu/certs";
#endif
}

std::string AuthManager::generate_session_token() {
    return bytes_to_hex(random_bytes(32));
}

bool AuthManager::constant_time_compare(const std::string& a, const std::string& b) {
    if (a.size() != b.size())
        return false;
    volatile unsigned char result = 0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        result |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
    }
    return result == 0;
}

// ── Config I/O ──────────────────────────────────────────────────────────────

bool AuthManager::load_config(const std::filesystem::path& cfg_path) {
    cfg_path_ = cfg_path;

    std::ifstream f(cfg_path);
    if (!f.is_open())
        return false;

    bool has_users = false;
    {
        std::unique_lock lock(mu_);
        users_.clear();

        std::string line;
        while (std::getline(f, line)) {
            // Trim
            while (!line.empty() && (line.back() == '\r' || line.back() == '\n'))
                line.pop_back();
            if (line.empty())
                continue;
            // Parse version header (e.g. "# Version: 1")
            if (line.starts_with("# Version: ")) {
                try {
                    int ver = std::stoi(line.substr(11));
                    if (ver != 1) {
                        spdlog::error("Unsupported config file version {} in {}", ver,
                                      cfg_path.string());
                        return false;
                    }
                } catch (const std::exception& e) {
                    spdlog::error("Malformed version line in {}: {}", cfg_path.string(), e.what());
                    return false;
                }
                continue;
            }
            if (line[0] == '#')
                continue;

            // Format: username:role:salt_hex:hash_hex
            std::istringstream ss(line);
            std::string username, role_str, salt_hex, hash_hex;
            if (!std::getline(ss, username, ':'))
                continue;
            if (!std::getline(ss, role_str, ':'))
                continue;
            if (!std::getline(ss, salt_hex, ':'))
                continue;
            if (!std::getline(ss, hash_hex, ':'))
                continue;

            UserEntry entry;
            entry.username = username;
            entry.role = string_to_role(role_str);
            entry.salt_hex = salt_hex;
            entry.hash_hex = hash_hex;
            users_[username] = std::move(entry);
        }

        has_users = !users_.empty();
        spdlog::info("Loaded {} user(s) from {}", users_.size(), cfg_path.string());
    }

    // Enrollment tokens + pending agents are NOT loaded here: since WS-6 6.2 they
    // live only in AuthDB (Postgres). The legacy enrollment-tokens.cfg /
    // pending-agents.cfg files are read exactly once by the boot importer.
    return has_users;
}

bool AuthManager::save_config() const {
    if (auth_db_) {
        // AuthDB handles persistence — no config file write needed
        return true;
    }

    std::shared_lock lock(mu_);

    auto parent = cfg_path_.parent_path();
    if (!parent.empty()) {
        std::error_code ec;
        std::filesystem::create_directories(parent, ec);
        if (ec) {
            spdlog::error("Cannot create config directory {}: {}", parent.string(), ec.message());
            return false;
        }
    }

#ifndef _WIN32
    // Set restrictive umask so the file is created with 0600 from the start,
    // closing the TOCTOU window where it could be world-readable.
    mode_t old_mask = umask(0077);
#endif
    std::ofstream f(cfg_path_, std::ios::trunc);
#ifndef _WIN32
    umask(old_mask);
#endif
    if (!f.is_open()) {
        spdlog::error("Cannot write config file {}", cfg_path_.string());
        return false;
    }

    f << "# Yuzu Server Configuration\n";
    f << "# Version: 1\n";
    f << "# Format: username:role:salt:hash\n";
    f << "# DO NOT EDIT — managed by yuzu-server\n\n";

    for (const auto& [name, entry] : users_) {
        f << entry.username << ':' << role_to_string(entry.role) << ':' << entry.salt_hex << ':'
          << entry.hash_hex << '\n';
    }
    f.close();

#ifndef _WIN32
    // Belt-and-suspenders: ensure 0600 even if the file pre-existed with looser perms.
    std::error_code perm_ec;
    std::filesystem::permissions(
        cfg_path_, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
        std::filesystem::perm_options::replace, perm_ec);
    if (perm_ec) {
        spdlog::warn("Failed to set permissions on {}: {}", cfg_path_.string(), perm_ec.message());
    }
#endif

    spdlog::info("Saved {} user(s) to {}", users_.size(), cfg_path_.string());
    return true;
}

// ── First-run setup ─────────────────────────────────────────────────────────

static std::string prompt(const std::string& msg, const std::string& default_val = {}) {
    if (default_val.empty()) {
        std::cout << msg << ": ";
    } else {
        std::cout << msg << " [" << default_val << "]: ";
    }
    std::cout.flush();

    std::string input;
    std::getline(std::cin, input);
    // Trim
    while (!input.empty() && (input.back() == '\r' || input.back() == '\n'))
        input.pop_back();

    if (input.empty() && !default_val.empty())
        return default_val;
    return input;
}

// F44: returns nullopt (caller refuses) when echo cannot be disabled on POSIX.
static std::optional<std::string> prompt_password(const std::string& msg) {
    std::cout << msg << ": ";
    std::cout.flush();

#ifdef _WIN32
    HANDLE hStdin = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    GetConsoleMode(hStdin, &mode);
    SetConsoleMode(hStdin, mode & ~ENABLE_ECHO_INPUT);
#else
    // POSIX: refuse unless stdin is a TTY whose echo we can clear. The RAII
    // guard restores the saved attributes on every exit path (early return,
    // exception from getline).
    struct termios saved{};
    if (!isatty(STDIN_FILENO) || tcgetattr(STDIN_FILENO, &saved) != 0) {
        std::cerr << "\nstdin is not a terminal; refusing to read a password without echo "
                     "control.\n";
        return std::nullopt;
    }
    struct termios noecho = saved;
    noecho.c_lflag &= ~static_cast<tcflag_t>(ECHO);
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &noecho) != 0) {
        std::cerr << "\nCould not disable terminal echo; refusing to read a password.\n";
        return std::nullopt;
    }
    struct EchoRestore {
        struct termios saved;
        ~EchoRestore() { tcsetattr(STDIN_FILENO, TCSAFLUSH, &saved); }
    } restore{saved};
#endif

    std::string pw;
    std::getline(std::cin, pw);
    while (!pw.empty() && (pw.back() == '\r' || pw.back() == '\n'))
        pw.pop_back();

    std::cout << '\n';

#ifdef _WIN32
    SetConsoleMode(hStdin, mode);
#endif

    return pw;
}

bool AuthManager::first_run_setup(const std::filesystem::path& cfg_path) {
    std::cout << "\n";
    std::cout << "╔══════════════════════════════════════════╗\n";
    std::cout << "║       Yuzu Server — First Run Setup      ║\n";
    std::cout << "╠══════════════════════════════════════════╣\n";
    std::cout << "║  No configuration file found.            ║\n";
    std::cout << "║  Let's create the administrator account. ║\n";
    std::cout << "╚══════════════════════════════════════════╝\n\n";

    // Admin account
    auto admin_name = prompt("Admin account name", "admin");
    if (admin_name.empty()) {
        std::cerr << "Account name cannot be empty.\n";
        return false;
    }
    auto admin_pw_opt = prompt_password("Admin password");
    if (!admin_pw_opt)
        return false;
    auto admin_pw = std::move(*admin_pw_opt);
    if (const auto verdict = check_password_policy(admin_pw);
        verdict != PasswordPolicyVerdict::kOk) {
        if (verdict == PasswordPolicyVerdict::kTooShort)
            std::cerr << std::format("Password must be at least {} bytes (UTF-8).\n",
                                     kMinPasswordBytes);
        else
            std::cerr << std::format("Password must be at most {} bytes.\n", kMaxPasswordBytes);
        return false;
    }
    auto admin_pw2 = prompt_password("Confirm admin password");
    if (!admin_pw2)
        return false;
    if (admin_pw != *admin_pw2) {
        std::cerr << "Passwords do not match.\n";
        return false;
    }

    std::cout << '\n';

    // Build and save config
    AuthManager mgr;
    mgr.cfg_path_ = cfg_path;
    mgr.upsert_user(admin_name, admin_pw, Role::admin);

    if (!mgr.save_config()) {
        std::cerr << "Failed to write config to " << cfg_path.string() << '\n';
        return false;
    }

    std::cout << "\nConfiguration saved to " << cfg_path.string() << '\n';
    std::cout << "You can now restart the server.\n\n";
    return true;
}

// ── Durable session store integration (HA WS-1/1a, ADR-2002 §4) ───────────────

std::string AuthManager::hash_token(const std::string& raw_token) {
    return sha256_hex(raw_token);
}

void AuthManager::note_session_store_degrade(const char* op) const {
    if (metrics_)
        metrics_->counter("yuzu_auth_session_store_degrade_total", {{"op", op}}).increment();
}

bool AuthManager::is_session_store_ok() const noexcept {
    return session_store_ == nullptr || session_store_->is_open();
}

bool AuthManager::derive_session_deadlines(Session& s, std::int64_t created_ms,
                                           std::int64_t expires_ms, std::int64_t last_activity_ms,
                                           std::int64_t mfa_verified_ms,
                                           std::int64_t elevated_until_ms,
                                           std::int64_t elevation_issued_ms, std::int64_t now_ms) {
    using namespace std::chrono;
    // Authored ABSOLUTE wall instants — display/audit and the suspend backstop
    // (is_elevated / validate consult these with a generous slack). A stored 0
    // (no proof / not elevated) maps to the epoch sentinel.
    s.expires_at = tp_from_ms(expires_ms);
    s.mfa_verified_at = tp_from_ms(mfa_verified_ms);
    s.elevated_until = tp_from_ms(elevated_until_ms);
    s.elevation_issued_at = tp_from_ms(elevation_issued_ms);
    s.last_activity_at = tp_from_ms(last_activity_ms);
    s.last_activity_persisted_at = s.last_activity_at;

    // Fail-closed sentinels FIRST, so an early return below leaves EVERY steady
    // field in the defined {} state — even when re-deriving a LIVE cached session
    // (`post_stamp_factor_recheck` re-derives `it->second` in place), where a partially-set
    // false path would otherwise leave a stale steady_elevated_until/mfa live
    // (adversarial-review K2). A false return means "do not honor / do not cache".
    s.steady_expires = {};
    s.steady_elevated_until = {};
    s.steady_last_activity = {};
    s.steady_mfa_verified = {};
    s.steady_last_persisted = {};

    const auto steady = steady_clock::now();
    // Base-lifetime authored-width ceiling (adversarial-review K1 / unhappy-path
    // UP-12, mirroring the elevation §4(b) width REJECT below): a corrupted
    // far-future `expires_at` — the same partial-row-corruption class §4(b)
    // defends `elevated_until` against, and which the wall backstop cannot catch
    // because it is anchored to that same corrupted instant — is REJECTED, not
    // honored for its claimed width. kMaxSessionLifetime is generous vs the fixed
    // 8h authored default (kSessionDuration), so every legitimate session passes.
    if (expires_ms - created_ms > kMaxSessionLifetimeMs)
        return false;
    // Base lifetime. Clamp `now_ms` up to created_at so a backward DB step (now
    // below creation) cannot inflate the remaining past the authored lifetime
    // (H2); a signed remaining <= 0 means already expired at populate — fail
    // closed (H4). The caller must not cache/honor a false return.
    // (std::max) parenthesised to dodge the <windows.h> `max` function-like macro
    // (same MSVC defense as the `min` sites below; GCC/Clang unaffected).
    const std::int64_t rem_session = expires_ms - (std::max)(now_ms, created_ms);
    if (rem_session <= 0)
        return false;
    s.steady_expires = steady + milliseconds(rem_session);

    // Idle slide anchor: age since last activity in the DB domain, clamped >= 0.
    // A future-dated last_activity (a backward DB step below the last
    // GREATEST-clamped touch) clamps idle_age to 0 (treated active-now) — the
    // deliberate availability-preserving choice (K3): idle is defense-in-depth
    // UNDER the absolute expiry, which steady_expires + the ceiling above bound.
    const std::int64_t idle_age = std::max<std::int64_t>(0, now_ms - last_activity_ms);
    s.steady_last_activity = steady - milliseconds(idle_age);
    // The durable-touch throttle starts from how stale the durable row already is
    // (same age), so the first post-populate touch persists iff the row is older
    // than the persist granularity. Steady-domain — never wall (CDX-P1-001).
    s.steady_last_persisted = s.steady_last_activity;

    // Elevation. {} (not elevated) unless ALL hold:
    //   - a grant is set and is not future-issued (now < issued = a backward step
    //     below the grant instant → treat as not elevated, fail closed);
    //   - the AUTHORED width `elevated_until - elevation_issued` is within the hard
    //     kMaxElevationWindow ceiling — a wider window (a forward-corrupted
    //     elevated_until, or an epoch-anchored enormous one) is REJECTED outright,
    //     the ADR §4(b) defense-in-depth bound (NOT clamped — a corrupted grant
    //     confers zero admin, not a capped 24h);
    //   - the remaining, computed against `max(now, issued)`, is positive — the H2
    //     clamp: a backward `now_ms` (below issued) cannot inflate the LIVED window
    //     past its authored width, because remaining is bounded by the width.
    s.steady_elevated_until = {};
    if (elevated_until_ms != 0 && now_ms >= elevation_issued_ms) {
        const std::int64_t kMaxElevMs = duration_cast<milliseconds>(kMaxElevationWindow).count();
        const std::int64_t width = elevated_until_ms - elevation_issued_ms;
        if (width > 0 && width <= kMaxElevMs) {
            const std::int64_t rem_elev =
                elevated_until_ms - (std::max)(now_ms, elevation_issued_ms); // (std::max): MSVC macro
            if (rem_elev > 0)
                s.steady_elevated_until = steady + milliseconds(rem_elev);
        }
    }

    // MFA proof. {} unless a proof exists and is not future-dated (a proof stamped
    // after `now_ms` is a backward step → treated as absent, matching the legacy
    // guard). mfa_step_up ages against this steady anchor.
    s.steady_mfa_verified = {};
    if (mfa_verified_ms != 0 && mfa_verified_ms <= now_ms)
        s.steady_mfa_verified = steady - milliseconds(now_ms - mfa_verified_ms);
    return true;
}

Session AuthManager::session_from_row(const yuzu::server::SessionRow& row, std::int64_t db_now_ms) {
    Session s;
    s.username = row.username;
    s.display_name = row.display_name;
    s.role = string_to_role(row.role);
    s.auth_source = row.auth_source;
    s.oidc_sub = row.oidc_sub;
    s.token_scope_service = row.token_scope_service;
    s.mcp_tier = row.mcp_tier;
    s.principal_kind = row.principal_kind.empty() ? "human" : row.principal_kind;
    // Adjudicate against the DB clock at read time and derive the local monotonic
    // deadlines. A false return (already expired at db_now) leaves the steady
    // sentinels {}; callers check that where it matters (validate rejects).
    (void)derive_session_deadlines(s, row.created_at_ms, row.expires_at_ms, row.last_activity_ms,
                                   row.mfa_verified_ms, row.elevated_until_ms,
                                   row.elevation_issued_ms, db_now_ms);
    return s;
}

bool AuthManager::wipe_user_sessions_durable(const std::string& username) {
    if (!session_store_)
        return true; // legacy in-memory path — nothing durable to fail
    if (auto r = session_store_->invalidate_user(username); !r) {
        spdlog::error("durable session wipe for user '{}' failed ({}) - session wipe did not "
                      "persist, retry (invalidate_user is idempotent)",
                      ::yuzu::log_key_token(username), r.error().message);
        note_session_store_degrade("invalidate_user"); // parity with the other degrade sites
        return false; // fail closed — caller must not report success (authdb-BLOCKING)
    }
    return true;
}

bool AuthManager::wipe_user_sessions_then_drop_cache(const std::string& username) {
    const bool persisted = wipe_user_sessions_durable(username);
    // No lock is held across the durable wipe above; mu_ is taken only for the erase and the
    // epoch bump. The drop runs after a failed wipe too, but it only closes the straddle when the
    // wipe persisted: after a failure the row survives and a later cold read can re-cache it.
    std::unique_lock lock(mu_);
    end_user_sessions_locked(username);
    return persisted;
}

bool AuthManager::persist_new_session(const std::string& raw_token,
                                      const yuzu::server::SessionWriteParams& params,
                                      bool* future_dated) {
    if (future_dated)
        *future_dated = false;
    // The cached Session's non-time fields come straight from params; its
    // adjudication deadlines are derived from the AUTHORED times (DB clock for a
    // durable store; this host's wall clock for the legacy path) so the cache
    // matches the durable row exactly.
    Session s;
    s.username = params.username;
    s.display_name = params.display_name;
    s.role = string_to_role(params.role);
    s.auth_source = params.auth_source;
    s.oidc_sub = params.oidc_sub;
    s.token_scope_service = params.token_scope_service;
    s.mcp_tier = params.mcp_tier;
    s.principal_kind = params.principal_kind.empty() ? "human" : params.principal_kind;

    // Read before the row is written: a revoke that lands during the mint must not leave a
    // clean ledger entry.
    std::uint64_t mint_epoch = 0;
    {
        std::shared_lock lock(mu_);
        mint_epoch = session_cache_epoch_;
    }

    std::string key = raw_token;
    if (session_store_) {
        auto p = params;
        p.token_hash = hash_token(raw_token);
        key = p.token_hash;
        auto r = session_store_->create(p);
        if (!r) {
            spdlog::error("AuthManager: durable session create failed for '{}': {}",
                          ::yuzu::log_key_token(s.username), r.error().message);
            note_session_store_degrade("create");
            return false; // fail closed — login not honored (ADR-0007)
        }
        const auto& a = *r;
        if (params.local_mfa.verified_ms > 0 && a.mfa_verified_ms == 0) {
            // The carried verification instant was later than the DB clock at the write
            // (it stepped back between the verification and now): the store kept NO proof and
            // NO binding. Never a clamped age-zero proof, so the mint is refused: delete the
            // row just written (this token only; it was never released) and cache nothing.
            if (metrics_)
                metrics_->counter("yuzu_auth_mfa_verification_future_dated_total").increment();
            spdlog::warn("AuthManager: refusing session for '{}': the carried MFA verification "
                         "instant is later than the database clock",
                         ::yuzu::log_key_token(s.username));
            if (auto del = session_store_->invalidate(p.token_hash); !del) {
                // The token is never released, so a row that survives holds no usable
                // credential; surface it all the same.
                spdlog::error("AuthManager: could not delete the refused session row ({})",
                              del.error().message);
                note_session_store_degrade("invalidate");
            }
            if (future_dated)
                *future_dated = true;
            return false;
        }
        derive_session_deadlines(s, a.created_at_ms, a.expires_at_ms, a.last_activity_ms,
                                 a.mfa_verified_ms, a.elevated_until_ms, a.elevation_issued_ms,
                                 a.db_now_ms);
    } else {
        // Legacy no-store path: this host's wall clock IS the authority. The same rule as
        // the store's SQL: a carried instant later than `now` is refused, never clamped.
        const std::int64_t now_ms = wall_now_ms();
        if (params.local_mfa.verified_ms > now_ms) {
            if (metrics_)
                metrics_->counter("yuzu_auth_mfa_verification_future_dated_total").increment();
            spdlog::warn("AuthManager: refusing session for '{}': the carried MFA verification "
                         "instant is later than the clock",
                         ::yuzu::log_key_token(s.username));
            if (future_dated)
                *future_dated = true;
            return false;
        }
        const std::int64_t mfa_ms = params.local_mfa.verified_ms > 0 ? params.local_mfa.verified_ms
                                                                     : params.mfa_verified_ms_abs;
        derive_session_deadlines(s, now_ms, now_ms + params.session_lifetime_ms, now_ms, mfa_ms,
                                 /*elevated_until*/ 0, /*elevation_issued*/ 0, now_ms);
    }
    if (mint_pre_cache_hook_for_test_)
        mint_pre_cache_hook_for_test_();
    std::unique_lock lock(mu_);
    if (session_store_)
        note_session_admitted_locked(key, s, session_cache_epoch_ == mint_epoch);
    sessions_[key] = s;
    return true;
}

void AuthManager::maybe_refresh_session_generation() const {
    if (!session_store_)
        return;
    bool do_refresh = false;
    {
        std::lock_guard<std::mutex> g(session_gen_mtx_);
        const std::int64_t now = steady_now_ms();
        // Single-flight: claim the refresh slot by advancing the gate BEFORE the
        // read (like RbacStore) so concurrent validators don't all poll PG.
        if (!session_gen_valid_ ||
            now - last_session_gen_refresh_ms_ >= kSessionGenRefreshMs) {
            last_session_gen_refresh_ms_ = now;
            do_refresh = true;
        }
    }
    if (!do_refresh)
        return;
    auto gen = session_store_->read_generation();
    if (!gen) {
        // Refresh failed (DB blip): keep serving the existing cache unchanged —
        // every cached session is still bounded by its absolute expires_at. Never
        // clear on failure (that would log out every locally-cached operator).
        spdlog::debug("AuthManager: durable session generation refresh failed: {}",
                      gen.error().message);
        note_session_store_degrade("generation_refresh");
        return;
    }
    // ANY difference from the cached value is a change, a LOWER one included
    // (#6079). A point-in-time restore or a failover to a lagging standby
    // can leave the stored counter below this replica's cached value; a
    // forward-only `>` test would keep the old value, miss every later
    // revocation (the counter climbs from the lower base) and keep serving
    // cached sessions, bounded only by the 8 h absolute lifetime. This
    // replica never writes `cached_session_gen_` on a local mutation (its
    // own bump is observed by this same poll like any other), so an
    // unchanged read is the only no-op and there is no clear loop. The gate
    // above only stamps a timestamp before the unlocked read, so a read
    // slower than the interval lets a second poll start; if they finish out
    // of order the stale one re-adopts the older value and the next poll
    // adopts the newer one again: up to two extra clears. Over-clearing
    // only forces durable re-reads, never drops a durable row
    // (a session held only in this cache, whose write-through failed, is
    // lost on a clear, which is fail-closed). The generation read MUST come
    // from the primary: a reader answered by alternating nodes with
    // different counters clears the cache on every flip (at most once per
    // replica per poll interval), an availability cost, never a bypass.
    // KNOWN RESIDUAL: a counter that is EXACTLY equal to the cached value at
    // the poll (restored to it, or regressed and climbed back to it between
    // two polls) is indistinguishable from "no change" and is not detected
    // here; a counter that passed it differs and is. The recovery runbook
    // keeps "restart every replica" as defence in depth.
    //
    // ORDER (#7815): a poll that finds a change stamps success only AFTER its clear, so it does not
    // present that change as freshly confirmed over entries it has not yet dropped. This does not
    // cover a second, slower poll that read the old value: it can still stamp success while this
    // clear is pending.
    bool changed = false;
    {
        std::lock_guard<std::mutex> g(session_gen_mtx_);
        changed = !session_gen_valid_ || *gen != cached_session_gen_;
        if (!changed)
            last_successful_session_gen_refresh_ms_ = steady_now_ms(); // bounded stale-serve anchor
    }
    if (!changed)
        return;
    if (before_session_cache_clear_for_test_)
        before_session_cache_clear_for_test_();
    {
        // The generation moved (a mutation landed, possibly on another replica,
        // or the counter regressed): drop the whole cache so the next lookup
        // re-reads authoritative state. Cleared under mu_, which is never held
        // together with session_gen_mtx_. The epoch moves in the SAME critical
        // section as the clear: a validation that captured the old epoch under its
        // step-1 shared lock may no longer insert its session (see the tail of
        // validate_session_durable).
        std::unique_lock lock(mu_);
        sessions_.clear();
        ++session_cache_epoch_;
    }
    std::lock_guard<std::mutex> g(session_gen_mtx_);
    cached_session_gen_ = *gen;
    session_gen_valid_ = true;
    last_successful_session_gen_refresh_ms_ = steady_now_ms();
}

std::optional<std::chrono::milliseconds> AuthManager::session_generation_age() const {
    std::lock_guard<std::mutex> g(session_gen_mtx_);
    if (!session_gen_valid_)
        return std::nullopt;
    return std::chrono::milliseconds{steady_now_ms() - last_successful_session_gen_refresh_ms_};
}

bool AuthManager::session_generation_view_stale() const {
    if (!session_store_)
        return false; // legacy in-memory: no cross-replica coherence to bound
    std::lock_guard<std::mutex> g(session_gen_mtx_);
    if (!session_gen_valid_)
        return true; // never confirmed a generation → don't trust the cache
    return (steady_now_ms() - last_successful_session_gen_refresh_ms_) >
           kSessionGenStaleServeBoundMs;
}

// ── Authentication ──────────────────────────────────────────────────────────

std::expected<UserEntry, AuthManager::UserLookupMiss>
AuthManager::find_user_or_hydrate(const std::string& username) {
    if (!auth_db_) {
        // cfg-file mode: the map IS the truth (unchanged by #5274).
        std::shared_lock lock(mu_);
        auto it = users_.find(username);
        if (it != users_.end())
            return it->second;
        return std::unexpected(UserLookupMiss::NotFound);
    }

    // #5274: AuthDB mode is DB-FIRST on every call — the credential is never
    // read from users_ (see the header doc: a cfg-seeded or other-replica-stale
    // cache entry would otherwise shadow a password changed in AuthDB). Read
    // OUTSIDE mu_ (durable PG I/O, same lock ordering as the other AuthDB-first
    // paths). get_user filters is_active, so a soft-deleted account is a miss.
    auto db_user = auth_db_->get_user(username);
    if (!db_user) {
        // Gate 2/4 re-review follow-up (security-guardian + authdb, converged
        // independently): InvalidUsername (get_user()'s own input-validation
        // rejection, #2755e3871) is NOT a store-health signal - it's a
        // rejected-shape input, the same class as a plain miss from the
        // caller's point of view. Routing it through the DbError branch below
        // would log a real attack attempt as a false "AuthDB lookup failed",
        // masking a genuine outage during exactly that attack.
        if (db_user.error() == yuzu::server::AuthDBError::UserNotFound ||
            db_user.error() == yuzu::server::AuthDBError::InvalidUsername)
            return std::unexpected(UserLookupMiss::NotFound);
        // #5342 Gate 7: this read runs on EVERY credential check now (#5274
        // made it DB-first), so the old "on a cold cache" wording was false.
        spdlog::error("AuthManager: AuthDB credential read for '{}' failed - failing closed "
                      "(transient store error, not a credential verdict)",
                      ::yuzu::log_key_token(username));
        return std::unexpected(UserLookupMiss::DbError);
    }

    // Gate 5 CH-1 re-review follow-up: stamp BEFORE the possible emplace, not
    // after - try_emplace no-ops if a concurrent write already installed an
    // entry, and this call must never touch that entry's version once it
    // exists (see the no-op comment below).
    db_user->role_version = next_role_version_();
    std::unique_lock lock(mu_);
    // #4020 warm-up for the cache's OTHER readers. try_emplace, never
    // insert_or_assign: a write path (upsert_user / reactivate_user /
    // commit_password_change) that landed while the read above was in
    // flight has already installed a NEWER entry than the row we hold, and the
    // write paths own cache refresh. Nothing here consults the cached
    // credential any more (#5274), so leaving an existing entry alone is safe.
    users_.try_emplace(username, *db_user);
    lock.unlock();
    // The credential returned is the DB row, never the cached copy (#5274).
    return std::move(*db_user);
}

std::expected<Role, VerifyFailure>
AuthManager::recheck_role_after_credential_check(const std::string& username, Role pre_check_role,
                                                  [[maybe_unused]] std::uint64_t pre_check_version,
                                                  const std::string& verified_hash_hex,
                                                  std::string_view context) {
    if (!auth_db_)
        return pre_check_role; // cfg-file mode: users_ IS the truth, nothing to re-check
    // TEST-ONLY seam (see set_role_recheck_race_hook_for_test's doc): fires
    // before this call's own row-locked read starts - a no-op (nullptr) in
    // production. Row-locking (below) means a hook that synchronously calls
    // update_role() here would self-deadlock (this thread would hold the row
    // lock later while its own hook blocks on it) - test seams that need a
    // GENUINE race drive the writer from a separate thread instead; see
    // set_role_recheck_race_hook_for_test's doc for the current contract.
    if (role_recheck_race_hook_for_test_)
        role_recheck_race_hook_for_test_();
    // #4107: row-locked re-check, closes the same-process divergence residual
    // by construction (serializes against any concurrent update_role()/
    // reactivate_user()) rather than detecting it after the fact via a
    // version counter - see recheck_role_locked's header doc for the full
    // mechanism. `pre_check_version` is now unused THROUGHOUT this function
    // (fjarvis Gate 8 catch: an earlier version of this comment wrongly
    // claimed the cfg-file-mode branch above used it - it doesn't, that
    // branch only reads `pre_check_role`). Kept in the signature only to
    // avoid touching both call sites in this same round - cleanup tracked
    // as a follow-up.
    std::optional<Role> result;
    // #5274: set inside the row lock when the stored hash is no longer the one
    // the caller verified the supplied password against.
    bool credential_changed = false;
    auto outcome = auth_db_->recheck_role_locked(
        username, [&](Role db_role, const std::string& db_hash, std::int64_t /*factor_gen*/) {
            // Invoked while AuthDB holds this row's lock - see the header doc.
            // Lock ORDERING invariant (cpp-expert Gate 8 catch): this is the
            // first place in this file mu_ is acquired from INSIDE an open
            // AuthDB transaction. Safe only because every DB write this file
            // makes (update_role_checked/reactivate_user/remove_user_checked, the first and
            // last through the #4966 owner's guarded transactions) completes its own
            // DB call BEFORE ever touching mu_ (the file-wide "never hold mu_
            // across a DB call" discipline, stated where each of those calls
            // takes mu_) - so no code path can be holding mu_ while ALSO
            // attempting to open a transaction that needs this same row lock,
            // which would deadlock against this one. A future change that holds
            // mu_ and then calls an AuthDB write method would break this.
            //
            // TEST-ONLY seam (see set_role_recheck_inside_lock_hook_for_test's
            // doc): a no-op (nullptr) in production.
            if (role_recheck_inside_lock_hook_for_test_)
                role_recheck_inside_lock_hook_for_test_();
            // #5274: a password change committed between the caller's DB-first
            // read (find_user_or_hydrate) and this row lock means the password was
            // verified against a credential that no longer exists. Deny - no
            // re-verify against the new hash; the user retries. Checked BEFORE the
            // cache write so a denied check leaves the cache untouched. The compare
            // is of two server-held hashes (no secret-dependent timing to protect),
            // but constant_time_compare costs nothing and keeps the idiom uniform.
            if (!constant_time_compare(db_hash, verified_hash_hex)) {
                credential_changed = true;
                return;
            }
            std::unique_lock lock(mu_);
            auto it = users_.find(username);
            if (it != users_.end()) {
                it->second.role = db_role;
                it->second.role_version = next_role_version_();
            }
            // else: the entry vanished from the cache mid-recheck. Provably
            // unreachable today (cpp-expert Gate 8 verified this by tracing):
            // the only eraser of a specific username is remove_user_checked(),
            // whose DB write (the owner's `deactivate_account`, the guarded soft
            // delete, #4966) takes this SAME row lock, so its cache-erase (which
            // runs strictly after that commit) cannot land before a callback
            // that already observed the row as active. Not a silent bypass if
            // this invariant is ever broken by a future change - `result` still
            // gets set to the DB-confirmed role either way, which is the
            // conservative choice (the row lock already proved the account is
            // active; a merely-absent cache entry is this process's own
            // bookkeeping lagging, not a signal to deny).
            result = db_role;
        });
    if (!outcome) {
        // #4020 Gate 3 quality-engineer follow-up: only a genuine UserNotFound
        // (soft-deleted/removed) means the cache is actually stale - evicting on
        // ANY failure (a transient QueryFailed/StoreBusy from pool contention)
        // would erase a perfectly valid, freshly-verified entry over a
        // momentary DB hiccup on an otherwise-successful credential check,
        // forcing a needless re-hydrate on this user's very next request. Fail
        // closed for THIS call either way (a DB outage must not silently fall
        // back to trusting a role we can no longer confirm), but only evict when
        // we've actually confirmed removal (External adversarial review,
        // fjarvis, C1: mirrors the reasoning that made this the right call for
        // a concurrent remove_user() specifically).
        if (yuzu::server::AuthDBError::UserNotFound == outcome.error()) {
            spdlog::warn("{}: user '{}' not active in AuthDB", context, username);
            std::unique_lock lock(mu_);
            users_.erase(username);
            return std::unexpected(VerifyFailure::kUnknownUser);
        }
        spdlog::error("{}: AuthDB re-check for '{}' failed (store error, not a removal) - "
                      "failing closed without touching the cache",
                      context, username);
        return std::unexpected(VerifyFailure::kStoreUnavailable);
    }
    if (credential_changed) {
        spdlog::warn("{}: credential for '{}' changed during verification (a password change "
                     "committed concurrently) - denying; the user retries",
                     context, username);
        if (metrics_)
            metrics_->counter("yuzu_auth_credential_changed_during_verify_total").increment();
        return std::unexpected(VerifyFailure::kCredentialChanged);
    }
    if (!result) // unreachable: a successful recheck always ran the callback
        return std::unexpected(VerifyFailure::kStoreUnavailable);
    return *result;
}

bool AuthManager::post_mint_role_recheck(const std::string& username, Role minted_role,
                                         const std::optional<std::string>& expected_hash_hex,
                                         std::optional<std::int64_t> expected_factor_gen,
                                         std::string_view context, MintDenial* why) {
    // #4107 check-then-mint gap (external adversarial review, fjarvis, PR
    // #4076): recheck_role_after_credential_check's row-locked read closes
    // the SAME-process/cross-replica divergence race for the read itself,
    // but a demotion (or, #5342, a credential change) committing strictly
    // AFTER that read and before this session's mint completes would still
    // land a session stamped with the pre-change role/credential.
    //
    // Closed here via the SAME pattern this codebase already uses for the
    // structurally identical OIDC/SAML deprovision-race (docs/
    // auth-architecture.md, "post-mint re-check"): mint normally, then
    // immediately re-verify against the authority and revoke-and-deny if it
    // diverged, rather than serializing the mint inside the row lock (that
    // would hold AuthDB's row lock across a SessionStore write — the shared
    // `session_meta` write-generation row — which is the cross-store lock
    // nesting docs/auth-architecture.md §3 rejects for this race class).
    //
    // Ordering proof — LOCK-based (#5342 Gate 8, M1). The re-read below is
    // `AuthDB::recheck_role_locked`: `SELECT role, password_hash ... FOR
    // UPDATE`, issued strictly AFTER persist_new_session's INSERT has
    // COMMITTED (so this session's durable row is visible to every later
    // statement, on any connection, under READ COMMITTED on single-primary
    // Postgres). Every writer this check races takes the SAME `auth.users`
    // row lock for its whole transaction (the owner's `set_local_role` and
    // `deactivate_account` (#4966), which `update_role_checked` / `remove_user_checked` call;
    // CredentialChangeOwner's `SELECT ... FOR UPDATE` → UPDATE → DELETE of the
    // account's sessions → COMMIT). For a credential change W, exactly one of:
    //   (1) W committed before this FOR UPDATE ran → this read sees the new
    //       hash → deny + revoke;
    //   (2) W holds the row lock (its UPDATE ran, not yet committed) → this
    //       FOR UPDATE WAITS for W's commit, then reads the new hash → deny +
    //       revoke (a plain read here would have seen the OLD hash past W's
    //       uncommitted UPDATE while W's session DELETE — which ran before this
    //       session existed — never sweeps it: the Gate 8 R1 defect);
    //   (3) W has not yet taken the row lock → this read sees the old hash and
    //       admits; W's later DELETE runs after this session's INSERT
    //       committed and therefore sweeps it.
    // The same three cases cover a demotion (`set_local_role` takes the row lock,
    // and its own in-memory sweep runs after its commit). The wait in (2) is
    // bounded by recheck_role_locked's txn-scoped lock_timeout; a timeout is
    // a store error → deny + revoke (fail closed). This reasoning assumes
    // single-primary Postgres; it would need re-deriving under read-replica
    // routing, the same caveat ADR-2001's own analogous cross-replica
    // guarantee (docs/adr/2001-scim-oidc-identity-linkage.md, "Known
    // residuals") flags for its own case.
    //
    // Lock-order safety: this call holds NO session_store lock while it waits
    // on `auth.users` (persist_new_session's transaction — and with it the
    // `session_meta` row lock — has already committed), and the callback does
    // no I/O and takes no mutex, so it cannot complete a cycle with
    // CredentialChangeOwner's `auth.users` → `session_store` order.
    //
    // Residual this does NOT close (same one ADR-2001/OIDC's own post-mint
    // recheck discloses for its structurally identical race): a demote
    // landing strictly between this call's own read and the response/
    // Set-Cookie actually reaching the client is not observable to this
    // function at all - closing that would mean holding this transaction
    // open all the way to the HTTP response, which is a different, larger
    // change than a role recheck. (A credential change in that window is
    // case (3): its DELETE sweeps the session.)
    //
    // wipe_user_sessions_durable/invalidate_user_sessions delete the
    // durable row directly rather than working off a stale local list,
    // which is what makes the revoke-on-divergence half of this function
    // (not just the read half above) cross-replica-correct too.
    //
    // #6079 factor generation. The same locked read also returns the account's
    // `mfa_factor_gen`, which a database trigger sets to a fresh value on EVERY change of
    // `mfa_enrolled_at` (clear, re-enrol, soft delete, whichever binary writes it) and
    // which every such writer changes under this same row lock. A BOUND proof carries the
    // generation its verifier read under that lock; a difference here means the factor
    // the proof was earned with has since been replaced, so the mint is revoked and
    // denied like a role change. The three cases above apply unchanged (a clear that
    // takes the lock after this read is covered by the gates' own generation equality).
    // Only the comparison runs under the lock: the revoke follows after it releases.
    //
    // Returns true (nothing to do) in cfg-file mode - `users_` IS the
    // truth there, nothing to diverge from.
    if (!auth_db_)
        return true;
    const auto deny = [&](MintDenial cause, const char* reason) {
        if (why)
            *why = cause;
        if (metrics_) {
            metrics_->counter("yuzu_auth_role_recheck_post_mint_denied_total", {{"reason", reason}})
                .increment();
        }
    };
    enum class Divergence { kNone, kRole, kCredential, kFactor };
    Divergence divergence = Divergence::kNone;
    Role db_role_seen = minted_role;
    std::int64_t db_factor_gen_seen = 0;
    auto post = auth_db_->recheck_role_locked(
        username, [&](Role db_role, const std::string& db_hash, std::int64_t db_factor_gen) {
            // Under the row lock: compare only — no I/O, no mutex.
            db_role_seen = db_role;
            db_factor_gen_seen = db_factor_gen;
            if (db_role != minted_role) {
                divergence = Divergence::kRole;
                return;
            }
            // #5342 Gate 7: the credential anchor. The caller verified the
            // password against `expected_hash_hex`; a session proven with the
            // OLD credential must not survive a change committed since (an
            // empty anchor never equals a stored hash, so it DENIES — fail
            // closed). Two server-held hashes, but constant_time_compare keeps
            // the idiom uniform.
            if (expected_hash_hex && !constant_time_compare(db_hash, *expected_hash_hex)) {
                divergence = Divergence::kCredential;
                return;
            }
            // #6079: a bound proof's generation must still be the account's.
            if (expected_factor_gen && db_factor_gen != *expected_factor_gen)
                divergence = Divergence::kFactor;
        });
    if (!post) {
        const bool removed = yuzu::server::AuthDBError::UserNotFound == post.error();
        spdlog::warn("{}: post-mint re-check for '{}' {} - revoking the session just minted",
                    context, username, removed ? "found the account no longer active"
                                                : "hit a store error (failing closed)");
        auto revoke = invalidate_user_sessions(username);
        deny(MintDenial::kRecheckUnavailable, removed ? "removed" : "store");
        (void)revoke; // best-effort revoke; the mint is already denied to the caller either way
        return false;
    }
    if (divergence == Divergence::kRole) {
        spdlog::warn("{}: post-mint re-check for '{}' found the role changed {} -> {} during "
                    "the mint (concurrent role-change race) - revoking the session just minted",
                    context, username, role_to_string(minted_role), role_to_string(db_role_seen));
        auto revoke = invalidate_user_sessions(username);
        deny(MintDenial::kRoleChanged, "role");
        (void)revoke;
        return false;
    }
    if (divergence == Divergence::kCredential) {
        spdlog::warn("{}: post-mint re-check for '{}' found the stored credential changed after "
                     "the password was verified (concurrent password change/reset) - revoking "
                     "the session just minted",
                     context, username);
        auto revoke = invalidate_user_sessions(username);
        deny(MintDenial::kCredentialChanged, "credential");
        (void)revoke;
        return false;
    }
    if (divergence == Divergence::kFactor) {
        spdlog::warn("{}: post-mint re-check for '{}' found the MFA factor changed after the "
                     "second factor was verified (generation {} -> {}) - revoking the session "
                     "just minted",
                     context, username, *expected_factor_gen, db_factor_gen_seen);
        auto revoke = invalidate_user_sessions(username);
        deny(MintDenial::kFactorChanged, "factor");
        (void)revoke;
        return false;
    }
    return true;
}

AuthManager::StampRecheck AuthManager::post_stamp_factor_recheck(const std::string& username,
                                                                 const std::string& token_hash,
                                                                 std::int64_t stamped_gen) {
    // The stamp half of the post-mint pattern (#6079). The stamp (SessionStore::mark_mfa)
    // has COMMITTED, so this session's row is visible to every later statement; the read
    // below is `AuthDB::recheck_role_locked`, `SELECT ... FOR UPDATE` on the account's
    // `auth.users` row, and every factor writer (enrol, clear, soft delete) takes that same
    // row lock for its whole transaction. For a factor change W exactly one of:
    //   (1) W committed before this FOR UPDATE ran -> the read sees the new generation ->
    //       the stamp is cleared;
    //   (2) W holds the row lock -> this read WAITS for W's commit, then sees the new
    //       generation -> cleared (a plain read would have seen the old one);
    //   (3) W has not taken the lock yet -> the read admits, and W's new generation lands
    //       after the stamp, so the stored (old) generation no longer equals the account's:
    //       a binding gate refuses the proof by equality. Nothing relies on the cleanup
    //       below succeeding.
    // Comparison only under the lock (no I/O, no mutex); the cleanup runs AFTER it releases,
    // so no AuthDB row lock is ever held across a SessionStore write (the cross-store
    // nesting docs/auth-architecture.md section 3 rejects). A wait is bounded by
    // recheck_role_locked's transaction-scoped lock_timeout; a timeout is a store error and
    // fails closed (the stamp is cleared and not reported as stamped).
    if (!auth_db_ || !session_store_)
        return StampRecheck::kHolds; // nothing to compare against / no durable stamp to clear
    std::int64_t db_gen = 0;
    auto post = auth_db_->recheck_role_locked(
        username, [&](Role, const std::string&, std::int64_t factor_gen) { db_gen = factor_gen; });
    const bool unverifiable = !post;
    const bool changed = post && db_gen != stamped_gen;
    if (!unverifiable && !changed)
        return StampRecheck::kHolds;

    if (unverifiable)
        spdlog::warn("post_stamp_factor_recheck: could not read the factor generation for '{}' "
                     "- clearing the proof just stamped (failing closed)",
                     ::yuzu::log_key_token(username));
    else
        spdlog::warn("post_stamp_factor_recheck: the MFA factor for '{}' changed after the "
                     "second factor was verified (generation {} -> {}) - clearing the proof "
                     "just stamped",
                     ::yuzu::log_key_token(username), stamped_gen, db_gen);
    if (metrics_)
        metrics_
            ->counter("yuzu_auth_mfa_stamp_denied_total",
                      {{"reason", unverifiable ? "unverifiable" : "factor_changed"}})
            .increment();
    // Cleanup, after the lock. A failure is logged and counted; this replica's cache is dropped
    // regardless. After a CHANGED factor the row stays bound to the old generation (refused by
    // equality); after an UNVERIFIABLE recheck the stamp holds the verifier's generation, which
    // is the current one unless a change raced, so a failed clear leaves a proof a binding gate
    // would admit.
    auto cleared = session_store_->clear_mfa_proof(token_hash);
    if (!cleared) {
        spdlog::error("post_stamp_factor_recheck: clearing the stamped proof failed ({}) - the "
                      "stored proof stays: after a changed factor it is bound to the previous "
                      "generation (a binding gate refuses it), after an unverifiable recheck it "
                      "is bound to the current one",
                      cleared.error().message);
        note_session_store_degrade("clear_mfa_proof");
        drop_cached_mfa_proof(token_hash);
    } else if (cleared->has_value()) {
        const auto& a = cleared->value();
        std::unique_lock lock(mu_);
        // The in-place re-derive below edits a cached entry's MFA proof, so it moves the
        // cache epoch in this same critical section (even when the entry is absent): a
        // cold validation that read the row before the clear holds a pre-clear copy and
        // must not cache it. See the tail of validate_session_durable (#8010).
        ++session_cache_epoch_;
        if (auto it = sessions_.find(token_hash); it != sessions_.end())
            (void)derive_session_deadlines(it->second, a.created_at_ms, a.expires_at_ms,
                                           a.last_activity_ms, a.mfa_verified_ms,
                                           a.elevated_until_ms, a.elevation_issued_ms, a.db_now_ms);
    } else {
        drop_cached_mfa_proof(token_hash);
    }
    return unverifiable ? StampRecheck::kUnverifiable : StampRecheck::kFactorChanged;
}

void AuthManager::drop_cached_mfa_proof(const std::string& key) {
    std::unique_lock lock(mu_);
    // The epoch moves whenever this critical section runs, whether or not `key` is cached:
    // a cold validation in flight holds a copy read before this proof change and must not
    // cache it (the entry is edited in place, not erased, so the erase paths' bump does
    // not cover it; #8010).
    ++session_cache_epoch_;
    if (auto it = sessions_.find(key); it != sessions_.end()) {
        it->second.steady_mfa_verified = {};
        it->second.mfa_verified_at = tp_from_ms(0);
    }
}

std::optional<std::string> AuthManager::session_username_for_key(const std::string& key) const {
    {
        std::shared_lock lock(mu_);
        if (auto it = sessions_.find(key); it != sessions_.end())
            return it->second.username;
    }
    if (!session_store_)
        return std::nullopt;
    auto found = session_store_->find(key);
    if (found && !found->has_value()) {
        std::unique_lock lock(mu_);
        mark_session_ended_locked(key);
    }
    if (!found || !found->has_value())
        return std::nullopt;
    return found->value().row.username;
}

std::optional<AuthManager::LiveMfaState>
AuthManager::read_live_mfa_state(const std::string& username) const {
    if (!auth_db_)
        return std::nullopt;
    auto st = auth_db_->mfa_status(username);
    if (!st)
        return std::nullopt;
    return LiveMfaState{st->enrolled, st->factor_gen, st->db_now_ms};
}

std::optional<std::string> AuthManager::authenticate(const std::string& username,
                                                     const std::string& password) {
    // Time the PBKDF2 verify path. Histogram is observed even on failure
    // (unknown user / bad password) because the dominant cost on a busy
    // server is the iteration loop itself, and a regression there hits
    // both branches equally. Buckets default to ms-scale; PBKDF2 at
    // 100k iterations runs ~50-150 ms on commodity hardware.
    const auto t_start = std::chrono::steady_clock::now();

    // #5342: an over-max password can never match (no setting site accepts
    // one) — reject without the DB read or PBKDF2, which bounds the hash input.
    // Never log the length.
    if (password_exceeds_max(password)) {
        spdlog::warn("Auth failed: over-length password for '{}'", ::yuzu::log_key_token(username));
        return std::nullopt;
    }

    // AuthDB-first lookup (#4020/#5274); a COPY, so PBKDF2 below runs off mu_.
    auto entry = find_user_or_hydrate(username);
    if (!entry) {
        if (entry.error() == UserLookupMiss::DbError)
            return std::nullopt; // AuthDB unreachable: fail closed, already logged, not a
                                 // bad-username signal (no unknown_user histogram sample)
        spdlog::warn("Auth failed: unknown user '{}'", ::yuzu::log_key_token(username));
        // F38: equalise cost with the known-user path (fixed dummy salt, result
        // discarded) so latency does not enumerate usernames.
        (void)pbkdf2_sha256(password, std::vector<uint8_t>(16, 0x5a), kPbkdf2Iterations);
        if (metrics_) {
            const auto elapsed =
                std::chrono::duration<double>(std::chrono::steady_clock::now() - t_start).count();
            metrics_
                ->histogram("yuzu_auth_login_duration_seconds",
                            {{"method", "password"}, {"result", "unknown_user"}})
                .observe(elapsed);
        }
        return std::nullopt;
    }

    auto salt = hex_to_bytes(entry->salt_hex);
    auto hash = pbkdf2_sha256(password, salt, kPbkdf2Iterations);

    if (!constant_time_compare(hash, entry->hash_hex)) {
        spdlog::warn("Auth failed: bad password for '{}'", ::yuzu::log_key_token(username));
        if (metrics_) {
            const auto elapsed =
                std::chrono::duration<double>(std::chrono::steady_clock::now() - t_start).count();
            metrics_
                ->histogram("yuzu_auth_login_duration_seconds",
                            {{"method", "password"}, {"result", "bad_password"}})
                .observe(elapsed);
        }
        return std::nullopt;
    }

    // Re-verify against AuthDB: catches a soft-deleted/removed user AND makes
    // this the authoritative role for the session about to be minted (#4020 +
    // Gate 2/3 governance follow-ups — see recheck_role_after_credential_check's
    // doc for the full rationale, including the row-lock serialization #4107
    // added to close the same-process divergence race).
    auto current_role = recheck_role_after_credential_check(
        username, entry->role, entry->role_version, entry->hash_hex, "Auth failed");
    if (!current_role)
        return std::nullopt; // every failure kind denies here (no session; logged by the helper)
    entry->role = *current_role;

    auto token = generate_session_token();
    yuzu::server::SessionWriteParams params;
    params.username = username;
    params.display_name = username; // local auth: username IS the human label
    params.role = role_to_string(entry->role);
    params.auth_source = "local";
    params.session_lifetime_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(kSessionDuration).count();
    // password login carries no MFA proof yet — a step-up stamps it later.
    // TEST-ONLY seam (see set_post_mint_race_hook_for_test's doc): fires
    // here, squarely inside the #4107 check-then-mint window - the row lock
    // has already released (recheck above returned) but the session has not
    // yet been minted. A no-op (nullptr) in production.
    if (post_mint_race_hook_for_test_)
        post_mint_race_hook_for_test_();
    // mu_ is not held here: persist_new_session does durable PG I/O and
    // re-takes mu_ to cache (non-recursive) — never hold mu_ across it.
    if (!persist_new_session(token, params))
        return std::nullopt; // durable-write failure → login not honored (ADR-0007)
    // #4107 check-then-mint gap: see post_mint_role_recheck's own doc.
    if (!post_mint_role_recheck(username, entry->role, entry->hash_hex, std::nullopt,
                                "Auth failed"))
        return std::nullopt;

    spdlog::info("User '{}' authenticated (role={})", username, params.role);
    if (metrics_) {
        const auto elapsed =
            std::chrono::duration<double>(std::chrono::steady_clock::now() - t_start).count();
        metrics_
            ->histogram("yuzu_auth_login_duration_seconds",
                        {{"method", "password"}, {"result", "success"}})
            .observe(elapsed);
    }
    return token;
}

std::expected<VerifiedCredential, VerifyFailure>
AuthManager::verify_password(const std::string& username, const std::string& password) {
    // Mirrors authenticate() up to the credential check but stops short of
    // session creation. Histogram labels match authenticate() so dashboards
    // continue to roll up "password verify" cost across both call sites.
    const auto t_start = std::chrono::steady_clock::now();
    // #5342: same over-max short-circuit as authenticate() (defence in depth —
    // AuthRoutes::verify_password_with_lockout already rejects before calling).
    // An over-max password can never match, so it is a credential verdict.
    if (password_exceeds_max(password)) {
        spdlog::warn("verify_password failed: over-length password for '{}'", ::yuzu::log_key_token(username));
        return std::unexpected(VerifyFailure::kBadCredential);
    }
    auto entry = find_user_or_hydrate(username); // AuthDB-first (#4020/#5274), a COPY
    if (!entry) {
        // #5342 Gate 7 (sec-3): a store error is TRANSIENT, never a wrong
        // password — the caller must not count it toward lockout or audit it
        // as a failed guess. Logged by the helper; no unknown_user sample.
        if (entry.error() == UserLookupMiss::DbError)
            return std::unexpected(VerifyFailure::kStoreUnavailable);
        spdlog::warn("verify_password failed: unknown user '{}'", ::yuzu::log_key_token(username));
        // F38: equalise cost with the known-user path (fixed dummy salt, result
        // discarded) so latency does not enumerate usernames.
        (void)pbkdf2_sha256(password, std::vector<uint8_t>(16, 0x5a), kPbkdf2Iterations);
        if (metrics_) {
            const auto elapsed =
                std::chrono::duration<double>(std::chrono::steady_clock::now() - t_start).count();
            metrics_
                ->histogram("yuzu_auth_login_duration_seconds",
                            {{"method", "password"}, {"result", "unknown_user"}})
                .observe(elapsed);
        }
        return std::unexpected(VerifyFailure::kUnknownUser);
    }
    auto salt = hex_to_bytes(entry->salt_hex);
    auto hash = pbkdf2_sha256(password, salt, kPbkdf2Iterations);
    if (!constant_time_compare(hash, entry->hash_hex)) {
        spdlog::warn("verify_password failed: bad password for '{}'", ::yuzu::log_key_token(username));
        if (metrics_) {
            const auto elapsed =
                std::chrono::duration<double>(std::chrono::steady_clock::now() - t_start).count();
            metrics_
                ->histogram("yuzu_auth_login_duration_seconds",
                            {{"method", "password"}, {"result", "bad_password"}})
                .observe(elapsed);
        }
        return std::unexpected(VerifyFailure::kBadCredential);
    }
    // Re-verify against AuthDB: catches a soft-deleted/removed user AND makes
    // this the authoritative role for the caller (same rationale as
    // authenticate() — see recheck_role_after_credential_check's doc). Its
    // failure kinds pass straight through (kUnknownUser / kStoreUnavailable /
    // kCredentialChanged).
    auto current_role = recheck_role_after_credential_check(
        username, entry->role, entry->role_version, entry->hash_hex, "verify_password failed");
    if (!current_role)
        return std::unexpected(current_role.error());
    if (metrics_) {
        const auto elapsed =
            std::chrono::duration<double>(std::chrono::steady_clock::now() - t_start).count();
        metrics_
            ->histogram("yuzu_auth_login_duration_seconds",
                        {{"method", "password"}, {"result", "success"}})
            .observe(elapsed);
    }
    // The hash the password was verified against, confirmed still current
    // under the row lock above — the anchor the rest of this login carries.
    return VerifiedCredential{*current_role, std::move(entry->hash_hex)};
}

std::string AuthManager::create_local_session(const std::string& username, Role role,
                                              const std::string& expected_hash_hex) {
    return mint_local_session(username, role, nullptr, expected_hash_hex);
}

std::string AuthManager::create_local_session(const std::string& username, Role role,
                                              const std::string& expected_hash_hex,
                                              const yuzu::server::LocalMfaProof& proof,
                                              MintDenial* denial) {
    return mint_local_session(username, role, &proof, expected_hash_hex, denial);
}

std::string AuthManager::create_local_session_for_test(const std::string& username, Role role,
                                                       bool mfa_verified) {
    if (!mfa_verified)
        return mint_local_session(username, role, nullptr, std::nullopt);
    // Bind the proof to the live identity when an AuthDB knows the user (the shape a
    // production verifier produces); an un-enrolled user, any error, or no AuthDB leaves it
    // unbound. A read error never fails the mint: existing call sites must not change.
    const auto live = read_live_mfa_state(username);
    yuzu::server::LocalMfaProof proof{0,
                                      (live && session_store_) ? live->db_now_ms : wall_now_ms()};
    if (live && live->enrolled && live->factor_gen > 0)
        proof.factor_gen = live->factor_gen;
    return mint_local_session(username, role, &proof, std::nullopt);
}

std::string AuthManager::mint_local_session(const std::string& username, Role role,
                                            const yuzu::server::LocalMfaProof* proof,
                                            const std::optional<std::string>& expected_hash_hex,
                                            MintDenial* denial) {
    if (denial)
        *denial = MintDenial::kNone;
    // A proof is {generation >= 0, instant > 0}. A binding without an instant (or a
    // negative value) is a caller bug: refuse rather than mint a session whose binding
    // means nothing.
    if (proof && (proof->verified_ms <= 0 || proof->factor_gen < 0)) {
        spdlog::error("create_local_session: invalid MFA proof for '{}' (instant {} generation {})"
                      " - refusing to mint",
                      ::yuzu::log_key_token(username), proof->verified_ms, proof->factor_gen);
        if (denial)
            *denial = MintDenial::kPersistFailed;
        return {};
    }
    auto token = generate_session_token();
    yuzu::server::SessionWriteParams params;
    params.username = username;
    params.display_name = username; // local auth: username IS the human label
    params.role = role_to_string(role);
    params.auth_source = "local";
    params.session_lifetime_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(kSessionDuration).count();
    if (proof)
        params.local_mfa = *proof; // carried verification instant + factor generation
    bool future_dated = false;
    if (!persist_new_session(token, params, &future_dated)) {
        // Durable-write failure (store configured but unreachable) or a refused
        // future-dated proof → no session. An empty token degrades to "not authenticated"
        // at the caller's cookie set / next validate (fail-safe), never a false success
        // (ADR-0007).
        if (future_dated) {
            if (denial)
                *denial = MintDenial::kVerificationFutureDated;
            return {};
        }
        spdlog::error("create_local_session: durable persist failed for '{}'", username);
        if (denial)
            *denial = MintDenial::kPersistFailed;
        return {};
    }
    // #4107 check-then-mint gap: see post_mint_role_recheck's own doc. This
    // function's `role` parameter can be arbitrarily stale by the time this
    // point is reached (its callers include /login/mfa's TOTP/recovery-code
    // verify, which reads a role from an earlier verify_password() call
    // across an entire TOTP-verification round trip, NOT /login/mfa/stepup -
    // that route re-proves MFA on an existing session and never calls this
    // function) - the fresh re-read here closes the gap
    // regardless of how wide that earlier window was. Same empty-token
    // fail-safe contract as the durable-write-failure branch above: no
    // session, degrades to "not authenticated" at the caller's cookie set.
    // #5342 Gate 7: the same re-read also requires the stored hash to still be
    // the one the caller verified (`expected_hash_hex`), so the window covers
    // a credential change exactly as it covers a role change. #6079: and, for a
    // BOUND proof, the account's factor generation to still be the one the
    // verifier read, so the window covers a factor replacement too.
    std::optional<std::int64_t> expected_gen;
    if (proof && proof->factor_gen > 0)
        expected_gen = proof->factor_gen;
    if (!post_mint_role_recheck(username, role, expected_hash_hex, expected_gen,
                                "create_local_session", denial))
        return {};
    // Stamp last_login_at on every successful login, not just the
    // MFA-verified TOTP path. The MFA-verified TOTP path already does
    // this as part of its counter UPDATE so calling here is harmless
    // duplicated work for that branch; for the no-MFA, recovery-code,
    // and OIDC paths it is the only place the column gets written.
    // Best-effort — touch_last_login is fail-silent (Gate 4
    // happy-path B1).
    if (auth_db_) {
        auth_db_->touch_last_login(username);
    }
    spdlog::info("Local session created for '{}' (mfa_verified={})", username, proof != nullptr);
    return token;
}

AuthManager::MfaStampOutcome
AuthManager::stamp_session_mfa_proof(const std::string& token,
                                     const yuzu::server::LocalMfaProof& proof) {
    if (token.size() > auth::kMaxSessionTokenLength)
        return MfaStampOutcome::kNoSession;
    if (proof.verified_ms <= 0 || proof.factor_gen < 0)
        return MfaStampOutcome::kInvalidProof;
    if (session_store_) {
        const std::string key = hash_token(token);
        // Durable write FIRST (bumps the generation → every replica's cache drops the
        // stale copy on its next refresh); the store writes the CARRIED instant and
        // generation (never its own now()) and RETURNs the row's time fields; the future-dated
        // check below reads `mfa_verified_ms`, and the cached copy is then dropped rather than
        // re-derived (see the drop after the recheck).
        auto r = session_store_->mark_mfa(key, proof);
        if (!r) {
            spdlog::error("mark_session_mfa_verified: durable write failed ({})",
                          r.error().message);
            note_session_store_degrade("mark_mfa");
            return MfaStampOutcome::kStoreError;
        }
        if (!r->has_value()) {
            std::unique_lock lock(mu_);
            mark_session_ended_locked(key);
            return MfaStampOutcome::kNoSession; // no such durable session
        }
        const auto& a = r->value();
        if (a.mfa_verified_ms == 0) {
            // The carried instant was later than the DB clock at the write: the store kept
            // NO proof and NO binding. A refusal the caller sees, never a clamped proof.
            if (metrics_)
                metrics_->counter("yuzu_auth_mfa_verification_future_dated_total").increment();
            spdlog::warn("mark_session_mfa_verified: the carried MFA verification instant is "
                         "later than the database clock - no proof stored");
            drop_cached_mfa_proof(key);
            return MfaStampOutcome::kFutureDated;
        }
        if (proof.factor_gen > 0 && auth_db_) {
            // S1: the factor may have been replaced between the verification and now.
            const auto username = session_username_for_key(key);
            StampRecheck verdict = StampRecheck::kUnverifiable;
            if (username) {
                verdict = post_stamp_factor_recheck(*username, key, proof.factor_gen);
            } else {
                // Cannot name the account to compare against: fail closed.
                spdlog::warn("mark_session_mfa_verified: cannot resolve the session's account "
                             "for the factor recheck - clearing the proof just stamped");
                if (auto cleared = session_store_->clear_mfa_proof(key); !cleared)
                    note_session_store_degrade("clear_mfa_proof");
                drop_cached_mfa_proof(key);
            }
            if (verdict == StampRecheck::kFactorChanged)
                return MfaStampOutcome::kFactorChanged;
            if (verdict == StampRecheck::kUnverifiable)
                return MfaStampOutcome::kStoreError;
        }
        // TEST-ONLY seam: no lock is held here (it may block to straddle a revocation).
        if (post_durable_write_hook_for_test_)
            post_durable_write_hook_for_test_("mfa_stamp");
        // Drop the cached copy instead of re-deriving it from `a`. `a` was read inside the
        // durable write, so by now it can predate a revocation that cleared the elevation and
        // evicted this entry, after which a validator repopulated the cache from the cleared
        // row; re-deriving the stale `a` into that fresh entry would resurrect the elevation
        // with no later generation poll to undo it. The drop advances the cache epoch, so the
        // next validate re-reads durable state under the epoch-guarded populate path.
        std::unique_lock lock(mu_);
        drop_cached_session_locked(key);
        return MfaStampOutcome::kStamped;
    }
    // Legacy no-store path: this host's clock is the authority, the same rule as the
    // store's SQL (an instant later than `now` is refused). There is no durable binding to
    // recheck here.
    const std::int64_t wall = wall_now_ms();
    if (proof.verified_ms > wall)
        return MfaStampOutcome::kFutureDated;
    std::unique_lock lock(mu_);
    auto it = sessions_.find(token);
    if (it == sessions_.end())
        return MfaStampOutcome::kNoSession;
    it->second.mfa_verified_at = tp_from_ms(proof.verified_ms);
    it->second.steady_mfa_verified =
        std::chrono::steady_clock::now() - std::chrono::milliseconds(wall - proof.verified_ms);
    return MfaStampOutcome::kStamped;
}

bool AuthManager::mark_session_mfa_verified(const std::string& token,
                                            const yuzu::server::LocalMfaProof& proof) {
    return stamp_session_mfa_proof(token, proof) == MfaStampOutcome::kStamped;
}

std::optional<std::chrono::system_clock::time_point>
AuthManager::elevate_session(const std::string& token, std::chrono::seconds duration) {
    if (token.size() > auth::kMaxSessionTokenLength)
        return std::nullopt;
    if (session_store_) {
        const std::string key = hash_token(token);
        // The store authors the grant in the DB clock domain and does the
        // "never past absolute expiry" clamp (LEAST) + dead-window guard in SQL,
        // atomically against the row's own expiry — no read-then-clamp TOCTOU
        // here (design-review S4). nullopt ⇒ absent OR the grant would already be
        // expired; either way the route maps it to 401 (fail-closed for a
        // privileged op). A degraded write ⇒ nullopt too.
        const std::int64_t dur_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(duration).count();
        auto r = session_store_->set_elevation(key, dur_ms);
        if (!r) {
            spdlog::error("elevate_session: durable set_elevation failed ({})", r.error().message);
            note_session_store_degrade("elevate");
            return std::nullopt;
        }
        if (!r->has_value())
            return std::nullopt;
        const auto& a = r->value();
        // TEST-ONLY seam: no lock is held here (it may block to straddle a revocation).
        if (post_durable_write_hook_for_test_)
            post_durable_write_hook_for_test_("elevate");
        // Drop the cached copy instead of re-deriving it from `a` (another replica picks the
        // grant up on its next generation refresh). `a` was read inside the durable write, so
        // by now it can predate a revocation that cleared the elevation and evicted this
        // entry, after which a validator repopulated the cache from the cleared row;
        // re-deriving the stale `a` into that fresh entry would resurrect the elevation with
        // no later generation poll to undo it. The drop advances the cache epoch, so the next
        // validate re-reads durable state under the epoch-guarded populate path.
        std::unique_lock lock(mu_);
        drop_cached_session_locked(key);
        return tp_from_ms(a.elevated_until_ms);
    }
    std::unique_lock lock(mu_);
    auto it = sessions_.find(token);
    if (it == sessions_.end())
        return std::nullopt;
    // Clamp to the session's own absolute lifetime — an elevation can never
    // outlive the cookie session that carries it (follow-up B, security review
    // 2026-06-30). (std::min) parenthesised to dodge the <windows.h> `min`
    // function-like macro on MSVC (see the note at validate_session below).
    const auto now = std::chrono::system_clock::now();
    const auto until = (std::min)(now + duration, it->second.expires_at);
    // Dead-window guard (governance hardening round, UP-1/UP-4): a session
    // that crosses its own absolute expires_at between validate_session and
    // this call clamps to `until <= now` — a window already in the past. Do
    // NOT mutate the session or report success for that: no granted audit, no
    // "200 ok" that misleads a scripted caller into believing it holds admin,
    // and no later spurious `role.elevation.expired` for a window that never
    // conferred privilege. The caller (POST /api/v1/elevate) already treats
    // nullopt as "session vanished between validate and elevate" → 401, which
    // is the correct outcome here too.
    if (until <= now)
        return std::nullopt;
    it->second.elevated_until = until;
    // Stamp the max-delta anchor together with elevated_until (auth_types.hpp
    // is_elevated ceiling, ADR-2002 §4): the granted window `until - now` is
    // already ≤ the caller-clamped duration, so it passes kMaxElevationWindow;
    // the anchor lets that ceiling re-check the invariant on every read.
    it->second.elevation_issued_at = now;
    // The steady deadline is what is_elevated adjudicates against (auth_types.hpp);
    // set it from the same window (legacy no-store path — this host's clock is
    // the authority, so steady_now + the granted duration).
    it->second.steady_elevated_until =
        std::chrono::steady_clock::now() +
        std::chrono::duration_cast<std::chrono::steady_clock::duration>(until - now);
    return until;
}

std::expected<bool, std::string> AuthManager::revoke_elevation(const std::string& token,
                                                               bool* lookup_degraded) {
    if (lookup_degraded)
        *lookup_degraded = false;
    if (token.size() > auth::kMaxSessionTokenLength)
        return false;
    if (session_store_) {
        const std::string key = hash_token(token);
        // Determine "was elevated" from authoritative state (cache-first), then
        // clear durably. was_elevated distinguishes a real step-down from a
        // no-op for the route's audit. The CLEAR is the fail-closed action and
        // does not depend on the read: elevate_session drops the cached entry
        // after its durable write, so this read is usually cache-cold, and a
        // degraded find must not stop the clear (the /elevate audit-failure
        // rollback would otherwise leave a live, unrecorded elevation).
        std::optional<Session> s;
        {
            std::shared_lock lock(mu_);
            if (auto it = sessions_.find(key); it != sessions_.end())
                s = it->second;
        }
        std::optional<std::string> find_error; // set when the authoritative read degraded
        if (!s) {
            auto found = session_store_->find(key);
            if (!found) {
                note_session_store_degrade("validate");
                find_error = found.error().message;
            } else if (!found->has_value()) {
                std::unique_lock lock(mu_);
                mark_session_ended_locked(key);
                return false; // definitively no such session → genuine no-op
            } else {
                s = session_from_row(found->value().row, found->value().db_now_ms);
            }
        }
        const bool was_elevated = s && is_elevated(*s);
        auto r = session_store_->clear_elevation(key);
        if (!r) {
            spdlog::error("revoke_elevation: durable clear failed ({})", r.error().message);
            note_session_store_degrade("invalidate_user");
            // The durable elevation is STILL LIVE (or, with a degraded read too, cannot be
            // ruled out) - surface the failure so the route fails closed instead of auditing
            // a false revocation.
            if (find_error)
                return std::unexpected("session lookup degraded: " + *find_error +
                                       "; durable clear also failed: " + r.error().message);
            return std::unexpected(std::string("durable clear failed: ") + r.error().message);
        }
        // Drop the cached entry (advancing the cache epoch) rather than zeroing it in place: a
        // validator that read the still-elevated durable row before the clear and is parked
        // before its cache insert re-inserts only while the epoch is unchanged
        // (validate_session_durable), so an in-place zero would let it put an elevated copy
        // back. The next validate re-reads the cleared durable row.
        {
            std::unique_lock lock(mu_);
            drop_cached_session_locked(key);
        }
        // With a degraded read was_elevated is UNKNOWN: the clear succeeded, so any elevation
        // is definitively gone. The returned value is then only whether a session ROW existed
        // (clear_elevation's RETURNING), NOT whether it was elevated, and `*lookup_degraded` is
        // set so the caller can say "unknown" rather than claim an elevation was ended.
        if (find_error && lookup_degraded)
            *lookup_degraded = true;
        return find_error ? *r : was_elevated;
    }
    std::unique_lock lock(mu_);
    auto it = sessions_.find(token);
    if (it == sessions_.end())
        return false;
    const bool was_elevated = is_elevated(it->second);
    it->second.elevated_until = {};        // clear → effective role reverts to base
    it->second.elevation_issued_at = {};   // clear the anchor together (auth_types.hpp)
    it->second.steady_elevated_until = {}; // the field is_elevated reads
    return was_elevated;
}

std::optional<std::string> AuthManager::reap_expired_elevation(const std::string& token) {
    if (token.size() > auth::kMaxSessionTokenLength)
        return std::nullopt;

    if (session_store_) {
        const std::string key = hash_token(token);
        // Cache-cheap: this runs on EVERY authenticated request via
        // resolve_session, AFTER validate_session has populated the cache, so the
        // shared-lock-first / exclusive-recheck dance (below) applies verbatim.
        {
            std::shared_lock lock(mu_);
            auto it = sessions_.find(key);
            if (it == sessions_.end() ||
                it->second.elevated_until.time_since_epoch().count() == 0 ||
                is_elevated(it->second))
                return std::nullopt;
        }
        std::string username;
        {
            std::unique_lock lock(mu_);
            auto it = sessions_.find(key);
            if (it == sessions_.end() ||
                it->second.elevated_until.time_since_epoch().count() == 0 ||
                is_elevated(it->second))
                return std::nullopt; // TOCTOU recheck (single-replica exactly-once)
            username = it->second.username;
            // No epoch bump: this only clears an elevation that has already lapsed (not
            // is_elevated), so a stale cold copy that still carries it is not elevated
            // either and grants nothing more than the cleared entry.
            it->second.elevated_until = {};
            it->second.elevation_issued_at = {};
            it->second.steady_elevated_until = {};
        }
        // Mirror the clear durably (bumps the generation → other replicas drop
        // the stale elevation on refresh). Cross-replica exactly-once is NOT
        // guaranteed for this passive-expiry audit — a rare duplicate
        // `role.elevation.expired` is acceptable (effectively-once, ADR-2002);
        // single-replica stays exact via the recheck above. Best-effort: the
        // cache is already cleared so this replica won't re-emit.
        if (auto r = session_store_->clear_elevation(key); !r)
            spdlog::debug("reap_expired_elevation: durable clear failed ({})", r.error().message);
        return username;
    }

    // Shared-lock-first (governance UP-1): this runs on EVERY authenticated
    // cookie request via AuthRoutes::resolve_session, so it must match
    // validate_session's discipline of staying on the shared lock in the
    // overwhelmingly common case (no lapsed elevation to reap) — an
    // unconditional exclusive lock here would reintroduce the full
    // serialisation of dashboard auth on `mu_` that validate_session's
    // need_write dance was built to avoid.
    {
        std::shared_lock lock(mu_);
        auto it = sessions_.find(token);
        if (it == sessions_.end())
            return std::nullopt;
        // Sentinel (epoch) means "never elevated" OR "already reaped/revoked"
        // — nothing to report. Still-live means nothing to report yet either.
        if (it->second.elevated_until.time_since_epoch().count() == 0 ||
            is_elevated(it->second))
            return std::nullopt;
    }

    // A lapsed, non-sentinel elevation was observed — escalate to the
    // exclusive lock to clear it. Re-find and re-check under the new lock
    // (TOCTOU): another thread may have reaped, manually revoked
    // (revoke_elevation / revoke_user_elevations), or invalidated the session
    // entirely between the two locks. The exactly-once / no-double-emit
    // guarantee is preserved by this re-check, not by the shared-lock probe.
    std::unique_lock lock(mu_);
    auto it = sessions_.find(token);
    if (it == sessions_.end())
        return std::nullopt;
    if (it->second.elevated_until.time_since_epoch().count() != 0 && !is_elevated(it->second)) {
        it->second.elevated_until = {};
        it->second.elevation_issued_at = {}; // clear the anchor together (auth_types.hpp)
        it->second.steady_elevated_until = {};
        return it->second.username;
    }
    return std::nullopt;
}

void AuthManager::expire_session_for_test(const std::string& token, std::chrono::seconds offset) {
    // CACHE-ONLY (both current callers use the legacy no-store AuthManager). Push
    // back BOTH the absolute wall instant (the suspend-backstop / display value)
    // and the steady deadline that validate/is_elevated actually adjudicate
    // against (ADR-2002 §4). A store-backed durable-expiry scenario is exercised
    // by the real reap tests instead, not by re-authoring here (create() authors
    // from now() and cannot stamp an absolute past-expiry).
    const std::string key = session_store_ ? hash_token(token) : token;
    std::unique_lock lock(mu_);
    auto it = sessions_.find(key);
    if (it == sessions_.end())
        return;
    it->second.expires_at -= offset;
    it->second.steady_expires -=
        std::chrono::duration_cast<std::chrono::steady_clock::duration>(offset);
}

void AuthManager::idle_session_for_test(const std::string& token,
                                        std::chrono::milliseconds elapsed) {
    // CACHE-ONLY, same contract as expire_session_for_test above (store-less callers).
    const std::string key = session_store_ ? hash_token(token) : token;
    std::unique_lock lock(mu_);
    auto it = sessions_.find(key);
    if (it == sessions_.end())
        return;
    it->second.last_activity_at -= elapsed;
    it->second.steady_last_activity -=
        std::chrono::duration_cast<std::chrono::steady_clock::duration>(elapsed);
}

void AuthManager::lapse_elevation_for_test(const std::string& token,
                                           std::chrono::milliseconds elapsed) {
    // CACHE-ONLY, same contract as expire_session_for_test above (store-less callers).
    const std::string key = session_store_ ? hash_token(token) : token;
    std::unique_lock lock(mu_);
    auto it = sessions_.find(key);
    if (it == sessions_.end())
        return;
    it->second.elevated_until -= elapsed;
    it->second.steady_elevated_until -=
        std::chrono::duration_cast<std::chrono::steady_clock::duration>(elapsed);
}

void AuthManager::expire_session_generation_poll_for_test() {
    std::lock_guard<std::mutex> g(session_gen_mtx_);
    last_session_gen_refresh_ms_ = steady_now_ms() - kSessionGenRefreshMs - 1;
}

void AuthManager::suppress_session_generation_poll_for_test() {
    std::lock_guard<std::mutex> g(session_gen_mtx_);
    last_session_gen_refresh_ms_ = steady_now_ms() + 3'600'000;
}

void AuthManager::age_session_generation_refresh_for_test(std::chrono::milliseconds age) {
    std::lock_guard<std::mutex> g(session_gen_mtx_);
    last_successful_session_gen_refresh_ms_ -= age.count();
}

void AuthManager::set_validate_pre_cache_hook_for_test(std::function<void()> hook) {
    validate_pre_cache_hook_for_test_ = std::move(hook);
}

void AuthManager::set_post_durable_write_hook_for_test(
    std::function<void(std::string_view op)> hook) {
    post_durable_write_hook_for_test_ = std::move(hook);
}

void AuthManager::set_between_local_erase_and_wipe_hook_for_test(std::function<void()> hook) {
    between_local_erase_and_wipe_hook_for_test_ = std::move(hook);
}

void AuthManager::set_role_recheck_race_hook_for_test(std::function<void()> hook) {
    role_recheck_race_hook_for_test_ = std::move(hook);
}

void AuthManager::set_role_recheck_inside_lock_hook_for_test(std::function<void()> hook) {
    role_recheck_inside_lock_hook_for_test_ = std::move(hook);
}

void AuthManager::set_post_mint_race_hook_for_test(std::function<void()> hook) {
    post_mint_race_hook_for_test_ = std::move(hook);
}

std::optional<Role> AuthManager::cached_role_for_test(const std::string& username) const {
    std::shared_lock lock(mu_);
    auto it = users_.find(username);
    if (it == users_.end())
        return std::nullopt;
    return it->second.role;
}

std::optional<std::uint64_t>
AuthManager::cached_role_version_for_test(const std::string& username) const {
    std::shared_lock lock(mu_);
    auto it = users_.find(username);
    if (it == users_.end())
        return std::nullopt;
    return it->second.role_version;
}

std::uint64_t AuthManager::next_role_version_() {
    return role_version_epoch_.fetch_add(1, std::memory_order_relaxed);
}

std::expected<int, std::string> AuthManager::revoke_user_elevations(const std::string& username) {
    if (session_store_) {
        // Durable clear FIRST (bumps the generation → every replica drops the
        // stale elevations on refresh); the store's count is authoritative
        // (sessions may live only on other replicas). Then drop this replica's cached copies,
        // advancing the cache epoch: a validator that read the still-elevated durable row
        // before the clear (a cold miss, or a cache HIT whose copy is written back) and is
        // parked before its insert must not re-cache an elevated copy, so an in-place zero
        // would not do. The next validate re-reads the cleared durable row.
        auto r = session_store_->clear_user_elevations(username);
        if (!r) {
            spdlog::error("revoke_user_elevations: durable clear failed ({})", r.error().message);
            note_session_store_degrade("invalidate_user");
            // Elevations may still be live durably - surface so the caller fails
            // closed rather than reporting a successful "0 cleared" (C2).
            return std::unexpected(std::string("durable clear failed: ") + r.error().message);
        }
        std::unique_lock lock(mu_);
        drop_cached_user_sessions_locked(username);
        return *r;
    }
    std::unique_lock lock(mu_);
    int cleared = 0;
    for (auto& [token, s] : sessions_) {
        if (s.username == username && is_elevated(s)) {
            s.elevated_until = {};
            s.elevation_issued_at = {};   // clear the anchor together (auth_types.hpp)
            s.steady_elevated_until = {}; // the field is_elevated reads
            ++cleared;
        }
    }
    return cleared;
}

void AuthManager::drop_local_sessions_of_user(const std::string& username) noexcept {
    try {
        std::unique_lock lock(mu_);
        if (session_store_) {
            // Durable mode: the clear already committed; evict this replica's cache and advance
            // the epoch so a racing validator cannot re-insert the pre-clear copy.
            drop_cached_user_sessions_locked(username);
            return;
        }
        for (auto& [key, s] : sessions_) {
            if (s.username == username) {
                s.elevated_until = {};
                s.elevation_issued_at = {};
                s.steady_elevated_until = {}; // the field is_elevated reads
            }
        }
    } catch (const std::exception& e) {
        spdlog::error("drop_local_sessions_of_user failed ({})", e.what());
    } catch (...) {
        spdlog::error("drop_local_sessions_of_user failed (unknown exception)");
    }
}

std::optional<Session>
AuthManager::validate_session(const std::string& token, SessionTouch touch, bool* unreadable,
                              std::chrono::milliseconds* confirmation_age, bool unnarrowed) const {
    if (unreadable)
        *unreadable = false;
    if (confirmation_age)
        *confirmation_age = std::chrono::milliseconds{0};
    // Reject overly-long tokens early to prevent DoS via map key exhaustion (#630).
    // This check intentionally fires BEFORE the mutex acquire below — rejecting
    // obviously invalid tokens without contention reduces lock contention under
    // token-spray attacks.
    //
    // An empty token is the "request carried no session cookie" value
    // (AuthRoutes::extract_session_cookie returns ""). It can never match a session:
    // create_session mints a random token and the store key is its SHA-256, so it is
    // refused here, before the durable path's generation read, cache probe and
    // store lookup, none of which can produce a session for it.
    if (token.empty() || token.size() > auth::kMaxSessionTokenLength)
        return std::nullopt;

    const bool idle_enabled = session_inactivity_ > std::chrono::seconds(0);

    // HA WS-1/1a: durable sessions take the store-backed path (cache + Postgres).
    // A store-less deployment (config-file-only, most unit tests) keeps the
    // legacy in-memory body below, byte-for-byte.
    if (session_store_) {
        auto session = validate_session_durable(token, idle_enabled, touch, unreadable,
                                                confirmation_age, /*sign_out_read=*/unnarrowed);
        // The one place an "unknown" is narrowed: a session this replica was told to end (or has
        // read as gone) is refused outright, whatever the store can say now.
        if (!session && unreadable && *unreadable && !unnarrowed &&
            !session_grace_allowed(hash_token(token)))
            *unreadable = false;
        return session;
    }

    std::shared_lock lock(mu_);

    auto it = sessions_.find(token);
    if (it == sessions_.end())
        return std::nullopt;

    auto now = std::chrono::system_clock::now();
    if (now > it->second.expires_at) // absolute lifetime — always enforced
        return std::nullopt;

    // Idle (inactivity) timeout (SOC 2 CC6.3): a sliding window UNDER the
    // absolute expiry. Decided here, BEFORE the touch below, so an active
    // session is kept alive while one idle past the window is rejected.
    const bool idle_expired =
        idle_enabled && (now - it->second.last_activity_at > session_inactivity_);

    // Throttle the in-memory touch (governance UP-1/UP-2). Sliding the window
    // needs the exclusive lock, so touching on EVERY request would serialise all
    // dashboard auth on `mu_` once the feature is on. Instead we slide it at most
    // once per `touch_granularity`, so a burst of requests for an active session
    // stays on the shared lock. The granularity is a quarter of the idle window
    // capped at 30s, so `last_activity_at` never lags real activity by more than
    // that — far inside any minutes-scale window — and an active session can
    // therefore never be wrongly evicted (it is always re-touched well before the
    // window elapses; idle-out fires within [window - granularity, window] of the
    // last request). Sub-4s windows floor the granularity at 0 → touch every
    // request (test/degenerate windows; correctness preserved, no throttle gain).
    // (std::min) is parenthesised to dodge the `min` function-like macro that
    // <windows.h> leaks on MSVC (without it: C2589 "illegal token '(' on right
    // side of '::'"). Portable; a no-op elsewhere.
    const auto touch_granularity =
        idle_enabled ? (std::min)(session_inactivity_ / 4, std::chrono::seconds(30))
                     : std::chrono::seconds(0);
    // `SessionTouch::kNone` (a stream recheck, or a request the page made by itself) adjudicates
    // identically but never slides.
    const bool need_touch = idle_enabled && !idle_expired && touch == SessionTouch::kSlide &&
                            (now - it->second.last_activity_at >= touch_granularity);

    // Copy the session BEFORE any lock manipulation to avoid a dangling
    // iterator after the erase/reap below.
    auto session_copy = it->second;

    // Take the exclusive lock ONLY when something must change: evict an idle
    // session, slide the (throttled) activity window, or run the large-map
    // opportunistic reap. The common cases — idle disabled, or an active session
    // already touched within the granularity — stay on the shared lock with no
    // serialisation (UP-1) and no O(N) sweep (UP-2).
    const bool need_write = idle_expired || need_touch || sessions_.size() > 100;
    if (need_write) {
        lock.unlock();
        std::unique_lock wlock(mu_);
        auto wnow = std::chrono::system_clock::now();

        // Opportunistic reap (G2-SEC-A1-004), extended to drop idle sessions
        // when the feature is on. Runs on the large map (pre-existing cadence)
        // and, when idle is enabled, whenever we already hold the lock to
        // touch/evict — so idle sessions stay bounded without a per-request
        // O(N) sweep.
        if (sessions_.size() > 100 || (idle_enabled && (need_touch || idle_expired))) {
            std::erase_if(sessions_, [&](const auto& p) {
                if (wnow > p.second.expires_at)
                    return true;
                return idle_enabled && (wnow - p.second.last_activity_at > session_inactivity_);
            });
        }

        if (idle_expired) {
            // The reap above already removed THIS session if it is still idle
            // under the write lock (the predicate re-reads last_activity with a
            // fresh `wnow`, so a concurrent boundary refresh keeps it alive).
            // Either way this request, which observed it idle, is rejected —
            // fails safe (a spurious 401 → the browser re-authenticates).
            return std::nullopt;
        }

        if (need_touch) {
            // Slide the window forward. Throttle the durable AuthDB mirror to at
            // most one write per kActivityPersistGranularity so the touch is not
            // a per-request SQL write.
            if (auto wit = sessions_.find(token); wit != sessions_.end()) {
                wit->second.last_activity_at = wnow;
                session_copy.last_activity_at = wnow;
                if (auth_db_ && wnow - wit->second.last_activity_persisted_at >=
                                    kActivityPersistGranularity) {
                    wit->second.last_activity_persisted_at = wnow;
                    session_copy.last_activity_persisted_at = wnow;
                }
            } else {
                // Raced an evict/invalidate between the two locks → reject.
                return std::nullopt;
            }
        }
        wlock.unlock();
    }

    return session_copy;
}

DurableMfaProof AuthManager::read_durable_mfa_proof(const std::string& token,
                                                    std::string_view expected_username) const {
    if (!session_store_) {
        // A serving process always has a SessionStore (the server refuses to start without
        // Postgres), so this is a wiring fault. No database clock exists to age a proof on,
        // and the replica's clocks must not stand in for it: unavailable, never "no proof".
        spdlog::error("read_durable_mfa_proof: no SessionStore attached - failing closed");
        return {DurableMfaProof::Source::kUnavailable, 0, 0};
    }
    if (token.empty() || token.size() > kMaxSessionTokenLength)
        return {DurableMfaProof::Source::kAbsent, 0, 0};
    const std::string key = hash_token(token);
    auto found = session_store_->find(key);
    if (!found) {
        spdlog::warn("read_durable_mfa_proof: durable session lookup degraded ({})",
                     found.error().message);
        note_session_store_degrade("validate");
        return {DurableMfaProof::Source::kUnavailable, 0, 0};
    }
    if (!found->has_value()) {
        std::unique_lock lock(mu_);
        mark_session_ended_locked(key);
        return {DurableMfaProof::Source::kAbsent, 0, 0};
    }
    const auto& f = found->value();
    if (f.row.username != expected_username)
        return {DurableMfaProof::Source::kAbsent, 0, 0};
    // The row is returned as read. Whether its stored generation may be trusted as a binding
    // is the caller's decision (`stored_binding_trustworthy` for the sticky latch,
    // `stored_binding_read_confirmed` for this read's `guard_unverified`): the binding applies to
    // a local session only, so an OIDC approver reading its IdP-seeded proof is not refused.
    return {.source = DurableMfaProof::Source::kRow,
            .mfa_verified_ms = f.row.mfa_verified_ms,
            .db_now_ms = f.db_now_ms,
            .mfa_factor_gen = f.row.mfa_factor_gen,
            .guard_unverified = f.guard_unverified};
}

bool AuthManager::stored_binding_trustworthy() const {
    // The stored generation is only trustworthy while the rebind guard is observed to be in
    // force (find() re-validates it behind a memo). Once it is not, a legacy writer could have
    // carried a binding the guard would have cleared: untrustworthy, never a bound proof. This
    // is the one place that logs and counts that degrade.
    if (session_store_ && session_store_->rebind_guard_ok())
        return true;
    // Once the guard is latched this runs on every gated request: sample the line (the first
    // always), the degrade counter below records all of them.
    static std::atomic<std::uint64_t> untrusted_hits{0};
    if (untrusted_hits.fetch_add(1, std::memory_order_relaxed) % 100 == 0)
        spdlog::warn("stored_binding_trustworthy: the session store's rebind guard is not in force "
                     "- failing closed (1 log per 100 refusals; the counter records all)");
    note_session_store_degrade("rebind_guard");
    return false;
}

bool AuthManager::stored_binding_read_confirmed(const DurableMfaProof& proof) const {
    if (!proof.guard_unverified)
        return true;
    // One catalog validation that could not run: not evidence the trigger is gone, so this is a
    // transient degrade of this read (counted as a validate degrade, retried by the caller), not
    // the sticky `rebind_guard` latch.
    note_session_store_degrade("validate");
    // Logged on the first refusal and every kUnverifiedReadLogEvery-th after it, so a persistent
    // catalog fault cannot become a log storm; the cause is logged once by the session store.
    const auto n = unverified_read_refusals_.fetch_add(1, std::memory_order_relaxed);
    if (n % kUnverifiedReadLogEvery == 0)
        spdlog::warn("stored_binding_read_confirmed: the session store's rebind guard could not be "
                     "validated - refusing local binding reads as unavailable ({} so far)",
                     n + 1);
    return false;
}

std::optional<Session>
AuthManager::validate_session_durable(const std::string& token, bool idle_enabled,
                                      SessionTouch touch, bool* unreadable,
                                      std::chrono::milliseconds* confirmation_age,
                                      bool sign_out_read) const {
    // Refresh cross-replica cache coherence BEFORE consulting the cache: a
    // create/invalidate/elevate/mfa mutation on any replica advances the durable
    // generation (a restore or failover can also lower it); either change clears
    // this replica's now-stale cache.
    maybe_refresh_session_generation();

    const std::string key = hash_token(token);

    // 1. Cache-first (shared lock) — but ONLY when the generation view is fresh
    // enough to trust. Past the stale-serve bound (a sustained refresh outage),
    // a cache hit is discarded so we go authoritative below (rbac_store pattern,
    // blocker #2): this bounds how long a revoked/demoted/elevated session can
    // ride a stale cache during a PG brownout to ~kSessionGenStaleServeBoundMs
    // rather than its 8h absolute expiry.
    //
    // The cache epoch is captured under this same shared lock, BEFORE any store
    // read and whether or not the cached entry is used, so it is ordered against
    // the clear in maybe_refresh_session_generation (which increments it under the
    // unique lock). The staleness check runs first, outside mu_: it takes
    // session_gen_mtx_, which is never held together with mu_.
    const bool cache_trusted = !session_generation_view_stale();
    // What a cache hit or an unreadable answer rests on; zeroed below for a store read.
    if (confirmation_age)
        *confirmation_age = session_generation_age().value_or(std::chrono::milliseconds{0});
    std::optional<Session> session_copy;
    std::uint64_t cache_epoch = 0;
    {
        std::shared_lock lock(mu_);
        // A sign-out this server could not persist: refused, whatever the cache or store says.
        if (const auto it = session_ledger_.find(key);
            it != session_ledger_.end() && it->second.state == GraceState::kSignedOut)
            return std::nullopt;
        // Likewise a sign-out recorded for a cookie not admitted before; its own retry may
        // still admit it, to delete the row.
        if (!sign_out_read && signed_out_unadmitted_.contains(key))
            return std::nullopt;
        cache_epoch = session_cache_epoch_;
        if (cache_trusted) {
            if (auto it = sessions_.find(key); it != sessions_.end())
                session_copy = it->second;
        }
    }

    const auto expired_now = [](const Session& sc) {
        // A {} steady_expires (expired at populate, or underived) reads as expired.
        return std::chrono::steady_clock::now() >= sc.steady_expires ||
               std::chrono::system_clock::now() > sc.expires_at + kWallSanitySkew;
    };

    // 2. Cache miss (or a distrusted stale cache) → authoritative store lookup.
    bool from_store = false;
    if (!session_copy) {
        auto found = session_store_->find(key);
        if (!found) {
            // Authoritative read degraded. Never silently grant, and there is
            // nothing cached to stale-serve for a token this replica has not
            // seen — fail the request (401 → client re-auths). A session minted
            // on THIS replica is in the cache and never reaches here on a blip.
            spdlog::warn("validate_session: durable session lookup degraded ({})",
                         found.error().message);
            note_session_store_degrade("validate");
            if (unreadable) {
                // One thing is still known without the store: the absolute lifetime of a cache
                // entry that is no longer trusted for anything else. Past it, the "no" is
                // definite. An ABSENT entry says nothing: a session change anywhere clears the
                // whole cache (and an elevation revoke or a refused account read drops
                // entries of sessions that stay valid), so a healthy session is often
                // uncached. A sign-out or revoke this replica knows of is taken out of the grace
                // by validate_session, from the ledger, not from this map.
                std::shared_lock lock(mu_);
                const auto it = sessions_.find(key);
                if (it == sessions_.end() || !expired_now(it->second))
                    *unreadable = true;
            }
            return std::nullopt;
        }
        if (!found->has_value()) {
            // Definitively absent. Marked ended, so that another stream of this session gets no
            // grace if the store stops answering before its own next check. A cookie with no
            // ledger record (a request carrying an unknown cookie reaches here) has nothing to
            // mark, so the exclusive lock is taken only when there is a record still to be ended.
            {
                std::shared_lock rlock(mu_);
                const auto rec = session_ledger_.find(key);
                if (rec == session_ledger_.end() || rec->second.state == GraceState::kEnded ||
                    rec->second.state == GraceState::kSignedOut)
                    return std::nullopt;
            }
            std::unique_lock wlock(mu_);
            mark_session_ended_locked(key);
            return std::nullopt;
        }
        // Adjudicate against the DB clock at read time (db_now) — session_from_row
        // derives the local monotonic deadlines from it, so a backward-skewed
        // replica cannot accept an expired session on a cache miss (design-review
        // B1). An already-expired-at-db_now row derives a {} steady_expires,
        // rejected by step 3.
        session_copy = session_from_row(found->value().row, found->value().db_now_ms);
        from_store = true;
    }

    // Adjudication uses the LOCAL MONOTONIC deadlines derived at populate (immune
    // to local wall skew/steps), with the generous wall ceiling as the suspend
    // backstop (steady_clock pauses across host suspend; ADR-2002 §4 / H5).
    const auto steady_now = std::chrono::steady_clock::now();
    const auto wall_now = std::chrono::system_clock::now();

    // 3. Absolute lifetime — always enforced.
    if (expired_now(*session_copy)) {
        if (!from_store) { // drop a stale cache entry
            std::unique_lock wlock(mu_);
            sessions_.erase(key);
        }
        return std::nullopt;
    }

    // 4. Idle (inactivity) timeout: a sliding window under the absolute expiry,
    // aged on the monotonic idle anchor.
    bool idle_expired =
        idle_enabled && (steady_now - session_copy->steady_last_activity > session_inactivity_);
    if (idle_expired && !from_store) {
        // A cache-hit idle anchor can lag a touch that landed on another replica
        // (touch does NOT bump the generation, so the cache is not cleared for
        // it). Re-check the authoritative row before evicting, so an
        // active-elsewhere session is not falsely idled out. On a degraded
        // re-check keep the cache-derived verdict (fail-safe: a spurious 401 →
        // re-auth, never a false keep-alive) and report it as `unreadable`: the
        // row was not read, so this is not evidence the session ended (#7815: a
        // stream recheck must ride its grace, not close as revoked).
        const auto found = session_store_->find(key);
        if (found && !found->has_value()) {
            std::unique_lock wlock(mu_);
            mark_session_ended_locked(key);
        }
        if (!found) {
            spdlog::warn("validate_session: idle re-read degraded ({})", found.error().message);
            note_session_store_degrade("validate");
            if (unreadable)
                *unreadable = true;
        } else if (found->has_value()) {
            session_copy = session_from_row(found->value().row, found->value().db_now_ms);
            from_store = true;
            if (expired_now(*session_copy))
                return std::nullopt;
            idle_expired =
                idle_enabled &&
                (std::chrono::steady_clock::now() - session_copy->steady_last_activity >
                 session_inactivity_);
        }
    }
    if (idle_expired) {
        // Evict from the local cache only — the durable row is left for the
        // absolute-expiry reaper; every replica independently derives idle
        // expiry from last_activity. Fails safe.
        std::unique_lock wlock(mu_);
        if (from_store) // the row says idle, not only this replica's cache
            mark_session_ended_locked(key);
        sessions_.erase(key);
        return std::nullopt;
    }

    // Account gate. A session built from a store row (the cold-miss read in step 2 or the
    // idle re-read in step 4; both set `from_store`) is served and cached only while
    // session_account_admits holds: a session whose LOCAL account is inactive or deleted is
    // rejected on every replica, whether or not the deactivation's own session wipe
    // persisted. It runs after the expiry and idle verdicts above so an expired or idled-out
    // row never costs an account read, and before step 5 so nothing refused is cached.
    if (from_store && !session_account_admits(key, *session_copy, unreadable))
        return std::nullopt;
    if (from_store && confirmation_age)
        *confirmation_age = std::chrono::milliseconds{0};

    // 5. Slide the activity window (throttled, kSlide only), mirror it durably, and (re)cache.
    const auto touch_granularity =
        idle_enabled ? (std::min)(session_inactivity_ / 4, std::chrono::seconds(30))
                     : std::chrono::seconds(0);
    // `SessionTouch::kNone` skips the slide and the durable mirror, and fills only a cold cache
    // entry (below); the adjudication is otherwise identical.
    const bool need_touch =
        idle_enabled && touch == SessionTouch::kSlide &&
        (steady_now - session_copy->steady_last_activity >= touch_granularity);
    if (need_touch) {
        session_copy->steady_last_activity = steady_now; // activity is now (monotonic)
        session_copy->last_activity_at = wall_now;       // keep the wall value in sync
        // Durable mirror, throttled to kActivityPersistGranularity. touch_activity
        // deliberately does NOT bump the generation, so it never invalidates any
        // replica's cache — the whole point of a sliding update being cheap. It
        // stamps now() in the store (the DB clock). The throttle rides the LOCAL
        // MONOTONIC clock (steady_last_persisted), NOT wall vs a DB-authored
        // timestamp: that cross-domain comparison let host skew suppress every
        // touch, idling out an actively-used session on another replica / after
        // failover (adversarial-review CDX-P1-001) — the exact cross-host-skew
        // contract WS-1/1a exists to close. Clamp the interval strictly below the
        // idle window (half it) so the durable row is never staler than the window
        // a cache-cold replica ages it against (C5/K10).
        const auto durable_persist_gran =
            idle_enabled ? (std::min)(kActivityPersistGranularity, session_inactivity_ / 2)
                         : kActivityPersistGranularity;
        if (steady_now - session_copy->steady_last_persisted >= durable_persist_gran) {
            session_copy->steady_last_persisted = steady_now;
            session_copy->last_activity_persisted_at = wall_now; // display only
            if (auto r = session_store_->touch_activity(key); !r) {
                spdlog::debug("validate_session: durable touch_activity failed ({})",
                              r.error().message);
                note_session_store_degrade("touch");
            }
        }
    }
    // TEST-ONLY seam: no lock is held here (it may block, or run a deactivation or
    // a sign-out on another manager, to straddle the cache clear).
    if (validate_pre_cache_hook_for_test_)
        validate_pre_cache_hook_for_test_();
    {
        std::unique_lock wlock(mu_);
        // A cache hit confirms nothing: only a store read may make the entry clean.
        note_session_admitted_locked(key, *session_copy,
                                     from_store && session_cache_epoch_ == cache_epoch);
        // A peek only fills a cold entry. Replacing one could move its idle anchor, or write a
        // copy taken before a concurrent request slid it back over that slide.
        if (touch == SessionTouch::kNone && sessions_.contains(key))
            return session_copy;
        // Insert only if no cache invalidation ran since this validation started
        // (ADR-0012 section 4, rule 2). The epoch moves with every clear of the cache
        // (the generation poll), every targeted erase (drop_cached_session_locked,
        // drop_cached_user_sessions_locked) and every in-place edit of a cached entry that
        // removes a proof or privilege (drop_cached_mfa_proof, the re-derives after a stamp or
        // a post-stamp clear, and the elevation clears in revoke_elevation and
        // revoke_user_elevations), so a revoke, wipe, account removal or refusal on THIS
        // replica, a proof stamp or clear, or an elevation revoke, also drops a validation
        // held across it. It does not move for an elevation GRANT (elevate_session: a stale
        // pre-grant copy under-grants and self-heals at the next generation poll), for
        // reap_expired_elevation (clears an already-lapsed elevation only), for this
        // function's own expiry and idle evictions, or for the legacy no-store paths. On a mismatch the session is
        // still returned to THIS caller, whose request is concurrent with the invalidation
        // and linearises before it, but it is not cached: a refusal here would reject an
        // unrelated in-flight request whenever any session anywhere is created or revoked,
        // and a retry would add a second read for nothing. The next request finds no entry
        // and reads the authoritative row. The mint insert in persist_new_session is
        // deliberately unguarded: the post-mint recheck compares the role, the credential
        // hash and the active state (and, for a mint carrying a bound MFA proof, the factor
        // generation), and revokes the account's sessions on a divergence in those; it does
        // not otherwise evict a freshly minted entry.
        if (session_cache_epoch_ == cache_epoch)
            sessions_[key] = *session_copy;
    }
    return session_copy;
}

void AuthManager::drop_cached_session_locked(const std::string& key) const {
    sessions_.erase(key);
    ++session_cache_epoch_;
}

std::size_t AuthManager::drop_cached_user_sessions_locked(const std::string& username) const {
    const auto before = sessions_.size();
    std::erase_if(sessions_, [&](const auto& pair) { return pair.second.username == username; });
    ++session_cache_epoch_;
    return before - sessions_.size();
}

void AuthManager::note_session_admitted_locked(const std::string& key, const Session& s,
                                               bool confirmed) const {
    const auto state = confirmed ? GraceState::kClean : GraceState::kDoubtful;
    if (auto it = session_ledger_.find(key); it != session_ledger_.end()) {
        if (it->second.state == GraceState::kDoubtful)
            it->second.state = state;
        return;
    }
    if (++session_ledger_inserts_ % kSessionLedgerPruneEvery == 0) {
        const auto now = std::chrono::steady_clock::now();
        std::erase_if(session_ledger_, [&](const auto& p) { return now >= p.second.expires; });
    }
    if (session_ledger_.size() >= session_ledger_max_) {
        if (std::chrono::steady_clock::now() >= session_ledger_untracked_until_)
            spdlog::warn("AuthManager: {} admitted sessions recorded, the limit; until one that "
                         "does not fit expires, an unrecorded session gets no grace while the "
                         "session store is unreadable",
                         session_ledger_.size());
        session_ledger_untracked_until_ =
            (std::max)(session_ledger_untracked_until_, s.steady_expires);
        return;
    }
    session_ledger_.emplace(key, SessionLedgerEntry{s.username, s.steady_expires, state});
}

void AuthManager::mark_session_ended_locked(const std::string& key) const {
    if (auto it = session_ledger_.find(key);
        it != session_ledger_.end() && it->second.state != GraceState::kSignedOut)
        it->second.state = GraceState::kEnded;
}

void AuthManager::end_session_locked(const std::string& key) const {
    mark_session_ended_locked(key);
    drop_cached_session_locked(key);
}

std::size_t AuthManager::end_user_sessions_locked(const std::string& username) const {
    for (auto& [key, entry] : session_ledger_) {
        if (entry.username == username && entry.state != GraceState::kSignedOut)
            entry.state = GraceState::kEnded;
    }
    return drop_cached_user_sessions_locked(username);
}

bool AuthManager::session_grace_allowed(const std::string& key) const {
    const auto now = std::chrono::steady_clock::now();
    std::shared_lock lock(mu_);
    if (const auto it = session_ledger_.find(key); it != session_ledger_.end())
        return it->second.state == GraceState::kClean && now < it->second.expires;
    return now >= session_ledger_untracked_until_;
}

void AuthManager::set_session_ledger_max_for_test(std::size_t max) {
    std::unique_lock lock(mu_);
    session_ledger_max_ = max;
}

bool AuthManager::session_account_admits(const std::string& key, const Session& session,
                                         bool* unreadable) const {
    // Closed three-way on the stored auth source. `local` sessions are keyed on an `auth.users`
    // account; federated (oidc, saml) principals need not be one (a ':' is not a valid account
    // name), so they pass; anything else, empty included, has no production writer and is
    // refused rather than guessed at.
    bool admit = false;
    if (session.auth_source == "local") {
        if (!auth_db_) {
            admit = true; // test wiring only; production wires both stores
        } else {
            // `user_exists` is active-only, own-schema and bounded-lease, and tells an
            // unreadable account store from an absent account: an unreadable store refuses.
            const auto active = auth_db_->user_exists(session.username);
            if (!active) {
                spdlog::warn("validate_session: account state for '{}' unreadable (AuthDB error "
                             "{}), refusing the session",
                             ::yuzu::log_key_token(session.username),
                             static_cast<int>(active.error()));
                note_session_store_degrade("account_state");
                if (unreadable)
                    *unreadable = true;
            } else if (!*active) {
                // Debug, not warn: a replayed cookie would log once per request; the counter
                // is the signal.
                spdlog::debug("validate_session: refusing a session whose account '{}' is not "
                              "active",
                              ::yuzu::log_key_token(session.username));
                if (metrics_)
                    metrics_->counter("yuzu_auth_session_account_inactive_total").increment();
                std::unique_lock wlock(mu_);
                mark_session_ended_locked(key); // reactivation removes the session anyway
            } else {
                admit = true;
            }
        }
    } else if (session.auth_source == "oidc" || session.auth_source == "saml") {
        admit = true;
    } else {
        // Plain warn: no production writer stores another source, so this is not a replay
        // flood; the counter is the alertable signal.
        spdlog::warn("validate_session: refusing a session with unknown auth source '{}'",
                     ::yuzu::log_key_token(session.auth_source));
        if (metrics_)
            metrics_->counter("yuzu_auth_session_unknown_source_total").increment();
    }
    if (!admit) {
        // Erase on EVERY refusal (fail closed: the next request goes cold). A copy can be
        // cached from before a stale-distrust window, where it was not consulted; leaving it
        // would flip this refusal back to a grant as soon as trust returns.
        std::unique_lock wlock(mu_);
        drop_cached_session_locked(key);
    }
    return admit;
}

bool AuthManager::invalidate_session(const std::string& token) {
    const std::string key = session_store_ ? hash_token(token) : token;
    bool db_persisted = true;
    if (session_store_) {
        // Durable delete FIRST (bumps the generation so every replica drops its
        // cached copy on the next refresh), then the local cache erase for
        // immediacy. On a store error the local cache is still erased (the
        // operator's "sign out NOW" intent is honored on THIS replica), but
        // db_persisted=false is returned so the caller does NOT report a clean
        // logout: the durable row survives, and validate_session_durable
        // rehydrates a valid Session from it on a cache miss (another replica,
        // or a copied cookie) — the exact fail-open (adversarial-round blocker
        // #3) this return closes. reap_expired only deletes by absolute expiry,
        // so an un-deleted row is NOT swept early.
        if (auto r = session_store_->invalidate(key); !r) {
            spdlog::error("invalidate_session: durable delete failed ({})", r.error().message);
            note_session_store_degrade("invalidate");
            db_persisted = false;
        }
    }
    std::unique_lock lock(mu_);
    end_session_locked(key);
    return db_persisted;
}

AuthManager::SignOut AuthManager::sign_out_session(const std::string& token,
                                                   bool store_unreadable_this_request) {
    if (!session_store_) {
        (void)invalidate_session(token); // no store, so nothing can fail to persist
        return SignOut::kDone;
    }
    const std::string key = hash_token(token);
    // A cookie that names no row is not deleted: the delete advances the generation (every
    // server drops its cache). Except when the caller's own read has just found the session or
    // its account unreadable: the existence read is then not asked (a failing store is not
    // waited on again), the delete runs regardless, and a row that turns out to be absent reads
    // as kDone and advances the generation like any other delete.
    if (!store_unreadable_this_request) {
        if (const auto found = session_store_->find(key); found && !found->has_value()) {
            std::unique_lock lock(mu_);
            end_session_locked(key);
            signed_out_unadmitted_.erase(key);
            return SignOut::kNoSession;
        }
    }
    if (invalidate_session(token)) {
        std::unique_lock lock(mu_);
        signed_out_unadmitted_.erase(key);
        return SignOut::kDone;
    }
    std::unique_lock lock(mu_);
    const auto it = session_ledger_.find(key);
    if (it == session_ledger_.end())
        return signed_out_unadmitted_.contains(key) ? SignOut::kRefusedHere : SignOut::kNotDone;
    it->second.state = GraceState::kSignedOut;
    drop_cached_session_locked(key);
    return SignOut::kRefusedHere;
}

void AuthManager::record_unadmitted_sign_out(const std::string& token) {
    const std::string key = hash_token(token);
    std::unique_lock lock(mu_);
    if (signed_out_unadmitted_.contains(key))
        return;
    const auto now = std::chrono::steady_clock::now();
    if (signed_out_unadmitted_.size() >= signed_out_unadmitted_max_ &&
        now >= signed_out_unadmitted_prune_at_) {
        // Expired entries only, and at most once a minute: a full map is not scanned per request.
        std::erase_if(signed_out_unadmitted_, [&](const auto& p) { return now >= p.second; });
        signed_out_unadmitted_prune_at_ = now + std::chrono::minutes(1);
    }
    if (signed_out_unadmitted_.size() >= signed_out_unadmitted_max_) {
        if (!signed_out_unadmitted_full_logged_)
            spdlog::warn("AuthManager: {} sign-outs of sessions not admitted here are held in "
                         "memory, the limit; further ones change nothing until there is room",
                         signed_out_unadmitted_.size());
        signed_out_unadmitted_full_logged_ = true;
        return;
    }
    signed_out_unadmitted_full_logged_ = false;
    signed_out_unadmitted_.emplace(key, now + kSessionDuration);
}

void AuthManager::set_unadmitted_sign_out_max_for_test(std::size_t max) {
    std::unique_lock lock(mu_);
    signed_out_unadmitted_max_ = max;
}

bool AuthManager::session_admitted_here(const std::string& token) const {
    const std::string key = hash_token(token);
    std::shared_lock lock(mu_);
    return session_ledger_.contains(key);
}

std::string AuthManager::session_admitted_username(const std::string& token) const {
    const std::string key = hash_token(token);
    std::shared_lock lock(mu_);
    const auto it = session_ledger_.find(key);
    return it == session_ledger_.end() ? std::string{} : it->second.username;
}

AuthManager::RevokeResult
AuthManager::invalidate_user_sessions(const std::string& username) {
    // Lock-ordering: AuthDB call OUTSIDE mu_, then take mu_ for the
    // in-memory erase. Same pattern as remove_user and update_role.
    //
    // Failure tolerance INTENTIONALLY DIFFERS from remove_user/update_role.
    // Those abort on DB write failure because removing a user is a
    // strictly-ordered durability operation: if the DB doesn't accept
    // the change, the in-memory cache must not diverge or the server's
    // first restart silently resurrects the deleted user. Revocation is
    // different — the operator's mental model is "kill this session NOW",
    // and the in-memory wipe IS the operationally-critical step (the
    // active cookie validating against `sessions_` stops working
    // immediately). We therefore wipe in-memory even on DB failure but
    // surface `db_persisted=false` so the caller can audit the partial
    // outcome and the operator knows to retry or restart.
    if (session_store_) {
        // Durable delete FIRST (bumps the generation → every replica drops the
        // cached copies on its next refresh). On success the store's count is
        // the fleet-wide total killed; on failure fall back to this replica's
        // local-erase count so the number is never falsely 0 while db_persisted
        // truthfully reports the partial outcome (Gate 6 COMPL-H1 / authdb-H1 /
        // UP-3). The local cache is wiped either way — the "kill NOW" intent is
        // honored on this replica even on a store error.
        bool db_persisted = true;
        std::size_t count = 0;
        if (auto r = session_store_->invalidate_user(username)) {
            count = static_cast<std::size_t>(*r);
        } else {
            db_persisted = false;
            spdlog::error("invalidate_user_sessions: durable delete failed ({})",
                          r.error().message);
            note_session_store_degrade("invalidate_user"); // parity with wipe/other sites
        }
        std::unique_lock lock(mu_);
        const auto erased = end_user_sessions_locked(username);
        if (!db_persisted)
            count = erased;
        return RevokeResult{count, db_persisted};
    }

    bool db_persisted = true;
    std::unique_lock lock(mu_);
    return RevokeResult{end_user_sessions_locked(username), db_persisted};
}

// ── User management ─────────────────────────────────────────────────────────

bool AuthManager::has_users() const {
    std::shared_lock lock(mu_);
    return !users_.empty();
}

bool AuthManager::is_auth_db_ok() const noexcept {
    // Legacy config-file-only deployments leave auth_db_ as nullptr.
    // That is not a /readyz failure — the readyz check should report ok
    // unless the operator opted into AuthDB and the DB is unhealthy.
    if (!auth_db_) {
        return true;
    }
    return auth_db_->is_ready();
}

std::vector<UserEntry> AuthManager::list_users() const {
    if (auth_db_) {
        auto result = auth_db_->list_users();
        if (result) {
            return *result;
        }
        // Fall through to in-memory on error
        spdlog::warn("AuthDB list_users failed, falling back to in-memory");
    }

    std::shared_lock lock(mu_);
    std::vector<UserEntry> out;
    out.reserve(users_.size());
    for (const auto& [_, e] : users_) {
        out.push_back(e);
    }
    return out;
}

bool AuthManager::upsert_user(const std::string& username, const std::string& password, Role role) {
    if (check_password_policy(password) != PasswordPolicyVerdict::kOk)
        return false; // length policy (G2-SEC-A1-003 minimum, #5342 maximum)
    auto salt = random_bytes(16);
    auto salt_hex = bytes_to_hex(salt);
    auto hash = pbkdf2_sha256(password, salt, kPbkdf2Iterations);

    if (auth_db_) {
        // Use AuthDB for persistence
        auto result = auth_db_->upsert_user(username, hash, salt_hex, role);
        if (!result) {
            spdlog::error("AuthDB upsert_user failed for '{}'", username);
            return false;
        }
    }

    std::unique_lock lock(mu_);
    // Check if role is changing for an existing user
    auto it = users_.find(username);
    bool role_changed = it != users_.end() && it->second.role != role;

    UserEntry entry;
    entry.username = username;
    entry.role = role;
    entry.salt_hex = salt_hex;
    entry.hash_hex = hash;
    // Gate 5 CH-1 re-review follow-up: a process-wide stamp, not a carried-
    // forward per-username counter - see UserEntry::role_version's doc for why
    // a per-username scheme (this call's first shape) still let the wholesale
    // entry-replace below reopen the ABA hole through remove_user()+
    // reactivate_user()/a cold re-hydrate, which reset the OLD counter to 0.
    entry.role_version = next_role_version_();
    users_[username] = std::move(entry);

    if (role_changed) {
        // Invalidate sessions so the user picks up the new role on next login
        // Prevents stale session role from granting old privileges (G4-CON-AUTH-001)
        end_user_sessions_locked(username);
    }
    lock.unlock(); // release before durable I/O and save_config (both take their own locks)

    // Mirror the wipe durably so the stale-role session cannot survive on another
    // replica or across a restart (no-op without a session store). Fail closed on
    // a durable-wipe error — the local cache erase above is only eviction in store
    // mode, so a failed durable delete would leave the old-role session live.
    //
    // RETRY-SAFETY CAVEAT (security-guardian Gate 8, LOW/latent): unlike
    // update_role_checked (whose repeat call also takes the `Unchanged` branch and so
    // re-runs the wipe; no route-level retry is promised, see
    // `UpdateRoleOutcome::UpdatedSessionWipeFailed`), this path recomputes `role_changed`
    // against the NOW-mutated in-memory role, so a retry after a wipe failure sees
    // role_changed=false and skips the wipe. That is safe today ONLY because no
    // production path demotes via upsert_user (dashboard create 409s on a dup
    // username; role edits route through update_role_checked; SCIM upserts at a
    // fixed Role::user). A future
    // demote-via-upsert MUST recompute role_changed against the durable/DB row (or
    // wipe unconditionally) before relying on retry to converge.
    if (role_changed && !wipe_user_sessions_then_drop_cache(username))
        return false;

    // Only save config file if NOT using DB (backwards compat)
    if (!auth_db_)
        save_config();

    return true;
}

void AuthManager::note_lifecycle_store_failure(const char* op) const {
    if (metrics_)
        metrics_->counter("yuzu_server_rbac_lifecycle_store_failure_total", {{"op", op}})
            .increment();
}

void AuthManager::evict_target_after_indeterminate_write(const std::string& username) {
    // The guarded write answered StoreFailure: the row MAY have committed (a lost COMMIT ack),
    // so neither the `users_` entry (a possibly stale role / active flag) nor any session of the
    // TARGET may keep being served. Fail toward re-authentication, never toward a stale grant:
    // this evicts only the target's own in-memory state, then makes the durable wipe attempt
    // (best effort here: the caller already answers StoreFailure, and a retry repeats it).
    // mu_ is taken only after the owner call returned, never across it.
    {
        std::unique_lock lock(mu_);
        users_.erase(username);
        end_user_sessions_locked(username);
    }
    if (!wipe_user_sessions_then_drop_cache(username))
        spdlog::warn("AuthManager: durable session wipe for '{}' after an indeterminate "
                     "lifecycle write also failed; the durable session row may survive until "
                     "the operation is retried",
                     username);
}

RemoveUserOutcome AuthManager::remove_user_checked(const std::string& username) {
    if (auth_db_) {
        // FAIL CLOSED (#4966): an AuthDB without the guard must never reach the unguarded
        // `AuthDB::remove_user`; server.cpp refuses to boot in this state, so this arm is the
        // belt for a mis-wired embedder or test.
        if (lifecycle_guard_unwired(true, rbac_store_ != nullptr)) {
            spdlog::error("AuthManager::remove_user_checked('{}'): the last-Administrator guard "
                          "is not wired (no RbacStore) - refusing to deactivate without it",
                          username);
            note_lifecycle_store_failure("deactivate");
            return RemoveUserOutcome::StoreFailure; // nothing was attempted: no eviction
        }
        // The guarded write FIRST, with no lock held: mu_ is never held across it (the
        // file-wide "never hold mu_ across a DB call" discipline, which
        // recheck_role_after_credential_check's mu_-inside-row-lock acquisition relies on to
        // stay deadlock-free against the owner's `auth.users` row lock).
        // With a SessionStore wired the deactivation transaction also advances the durable
        // session generation, so every replica's session cache is cleared by its next poll even
        // when the wipe below fails; without one there is no session_store schema to touch.
        const auto res = rbac_store_->deactivate_account(
            username, session_store_ ? SessionGenerationMode::kBumpSessionGeneration
                                     : SessionGenerationMode::kNoSessionStore);
        using Kind = AccountDeactivationResult::Kind;
        if (res.kind == Kind::kLastAdministratorRefused)
            return RemoveUserOutcome::LastAdministratorRefused; // nothing changed: no cleanup
        if (res.kind == Kind::kStoreFailure) {
            spdlog::error("AuthManager::remove_user_checked: guarded deactivation of '{}' failed: {}",
                          username, res.err);
            note_lifecycle_store_failure("deactivate");
            // The row may or may not be deactivated (a lost COMMIT ack). The target is the
            // account being removed and its credentials are already revoked at every caller, so
            // fail toward re-authentication; the answer is still StoreFailure, never success.
            evict_target_after_indeterminate_write(username);
            return RemoveUserOutcome::StoreFailure;
        }
        const bool deactivated = (res.kind == Kind::kDeactivated);

        // In-memory cache/session cleanup is a best-effort side effect only for the RETURN
        // VALUE of the cache erase: on a cold-booted server users_ may never have been warmed
        // for this username even though the DB row existed and was just soft-deleted, and
        // reporting that as failure would turn a SCIM deprovision into a fail-closed 500 loop
        // on restart. The DB write is authoritative. It also runs for NotFound, so a repeat after a
        // failed durable wipe (the row is then already inactive) re-runs the session wipe.
        std::unique_lock lock(mu_);
        users_.erase(username);
        // Invalidate all active sessions belonging to this user
        // to prevent deleted users from retaining access (CHAOS-T1-001)
        end_user_sessions_locked(username);
        lock.unlock();
        // Fail closed on a durable-wipe error (see wipe_user_sessions_durable): a removed
        // user's sessions must not survive because the durable delete was lost; the operator
        // retries (invalidate_user is idempotent). The answer says whether THIS call removed
        // the row, so the caller never reports an uncommitted removal.
        if (!wipe_user_sessions_durable(username)) {
            spdlog::error("AuthManager::remove_user_checked: durable session wipe for '{}' "
                          "failed ({})",
                          username, deactivated ? "the account IS deactivated" : "row was already inactive");
            return deactivated ? RemoveUserOutcome::RemovedSessionWipeFailed
                               : RemoveUserOutcome::StoreFailure;
        }
        return deactivated ? RemoveUserOutcome::Removed : RemoveUserOutcome::NotFound;
    }

    std::unique_lock lock(mu_);
    auto erased = users_.erase(username) > 0;
    if (erased) {
        // Invalidate all active sessions belonging to this user
        // to prevent deleted users from retaining access (CHAOS-T1-001)
        end_user_sessions_locked(username);
    }

    lock.unlock();
    if (erased && !wipe_user_sessions_durable(username)) // no-op (true) w/o store
        return RemoveUserOutcome::RemovedSessionWipeFailed;
    save_config();

    return erased ? RemoveUserOutcome::Removed : RemoveUserOutcome::NotFound;
}

std::optional<bool> AuthManager::would_strand_last_administrator(const std::string& username) const {
    if (!auth_db_ || !rbac_store_)
        return std::nullopt;
    const auto r = rbac_store_->would_strand_last_administrator(username);
    if (!r.ok) {
        spdlog::warn("AuthManager::would_strand_last_administrator('{}'): advisory read failed: {}",
                     username, r.err);
        note_lifecycle_store_failure("would_strand");
        return std::nullopt;
    }
    return r.would_strand;
}

std::optional<bool> AuthManager::holds_administrator_grant(const std::string& username) const {
    if (!rbac_store_)
        return std::nullopt;
    const auto roles = rbac_store_->get_principal_roles_checked("user", username);
    if (!roles) {
        spdlog::warn("AuthManager::holds_administrator_grant('{}'): grant read failed: {}",
                     username, roles.error());
        note_lifecycle_store_failure("grant_read");
        return std::nullopt;
    }
    return std::ranges::any_of(*roles, [](const auto& pr) { return pr.role_name == "Administrator"; });
}

std::optional<bool>
AuthManager::holds_active_administrator_grant(const std::string& username) const {
    const auto granted = holds_administrator_grant(username);
    if (!granted || !*granted)
        return granted;
    // A grant row survives a deactivation, so a local account must also be ACTIVE: the same
    // active-only account predicate that session admission uses. A federated principal id
    // contains ':' (never a valid account name) and has no auth.users row, so the grant alone
    // answers for it. An unreadable account store is "cannot tell", never a yes.
    if (username.find(':') != std::string::npos)
        return true;
    if (!auth_db_)
        return std::nullopt;
    const auto active = auth_db_->user_exists(username);
    if (!active) {
        spdlog::warn("AuthManager::holds_active_administrator_grant('{}'): account state read "
                     "failed (AuthDB error {})",
                     ::yuzu::log_key_token(username), static_cast<int>(active.error()));
        note_lifecycle_store_failure("grant_read");
        return std::nullopt;
    }
    return *active;
}

std::optional<bool> AuthManager::account_is_active(const std::string& username) const {
    if (!auth_db_)
        return std::nullopt;
    const auto active = auth_db_->user_exists(username);
    if (!active) {
        spdlog::warn("AuthManager::account_is_active('{}'): account state read failed "
                     "(AuthDB error {})",
                     ::yuzu::log_key_token(username), static_cast<int>(active.error()));
        return std::nullopt;
    }
    return *active;
}

std::optional<bool> AuthManager::holds_local_admin_role(const std::string& username) const {
    const auto role = get_user_role(username);
    if (role)
        return *role == Role::admin;
    if (role.error() == GetUserRoleError::NotFound)
        return false;
    return std::nullopt;
}

bool AuthManager::remove_user(const std::string& username) {
    return remove_user_checked(username) == RemoveUserOutcome::Removed;
}

bool AuthManager::reactivate_user(const std::string& username) {
    // No AuthDB, no soft-delete to reverse — config-file-only deployments
    // never set is_active=0 in the first place (remove_user() there just
    // erases the in-memory/config entry outright).
    if (!auth_db_) {
        spdlog::error("AuthManager::reactivate_user: no AuthDB configured for '{}'", username);
        return false;
    }

    // Wipe-first: sessions that exist when an account is reactivated are removed, so a
    // session left behind by an earlier deactivation (whose own wipe may not have persisted)
    // cannot become valid again. A sign-in whose credential check started after the
    // reactivation is a new sign-in. One residual remains: a login that carries no bound MFA
    // proof, whose first factor was verified before the deactivation, can still mint after the
    // reactivation (reactivation keeps the password), because the post-mint recheck compares
    // the role, the credential hash and the active state, and all three match. A login that
    // carries a bound proof earned before the deactivation is denied instead: the deactivation changed the account's factor
    // generation and the recheck compares it. Local erase, then the durable wipe; if the wipe
    // does not persist the account stays inactive and the caller retries (invalidate_user is
    // idempotent).
    {
        std::unique_lock lock(mu_);
        end_user_sessions_locked(username);
    }
    // TEST-ONLY seam (see set_between_local_erase_and_wipe_hook_for_test's doc); no lock held.
    if (between_local_erase_and_wipe_hook_for_test_)
        between_local_erase_and_wipe_hook_for_test_();
    if (!wipe_user_sessions_durable(username)) {
        spdlog::error("AuthManager::reactivate_user: durable session wipe for '{}' failed, "
                      "leaving the account inactive",
                      ::yuzu::log_key_token(username));
        return false;
    }
    {
        // Drop again now the wipe has persisted: a validation that began after the local erase
        // above can have read the then-present row and cached the pre-change session. (Not on
        // the failure path: for a deactivated account the account stays inactive there and the
        // gate refuses. An already-active account whose wipe fails keeps a gap-cached session
        // until the next generation poll: bounded, and no worse than before.)
        std::unique_lock lock(mu_);
        end_user_sessions_locked(username);
    }

    // DB write FIRST, outside mu_ — mirrors remove_user/update_role's lock
    // ordering: the durable row is authoritative, the in-memory map is a
    // read-optimization layered on top, never the other way around.
    auto result = auth_db_->reactivate_user(username);
    if (!result) {
        spdlog::error("AuthDB reactivate_user failed for '{}'", username);
        return false;
    }

    // remove_user() erased this username from users_; re-read the REAL row
    // (role/credential-hash/identity_source) from AuthDB rather than
    // synthesizing a stale entry, so get_user_role/list_users reflect the
    // reactivated account immediately rather than only after a fresh login.
    auto entry = auth_db_->get_user(username);
    if (!entry) {
        spdlog::error("AuthManager::reactivate_user: AuthDB reactivated '{}' but the row could "
                      "not be re-read afterward",
                      username);
        return false;
    }

    // Gate 5 CH-1 re-review follow-up (cpp-safety + cpp-expert, converged
    // independently): AuthDB::get_user() has no knowledge of role_version, so
    // `*entry` defaults it to 0 - a wholesale entry-replace exactly like
    // upsert_user()'s, and needs the same process-wide stamp for the same
    // reason: every writer pairs `.role`/`.role_version` together (an
    // invariant #4107's row-locking rewrite still relies on for cache
    // write-ordering, even though nothing compares this value for
    // correctness anymore - see UserEntry::role_version's doc).
    entry->role_version = next_role_version_();

    std::unique_lock lock(mu_);
    users_[username] = *entry;
    return true;
}

// ── Password change / reset (#5342) ─────────────────────────────────────────

yuzu::server::CredentialChangeOutcome
AuthManager::commit_password_change(const yuzu::server::CredentialChangeRequest& request) {
    // No owner (cfg-file-only mode, or a server wired without Postgres): there
    // is no durable credential to change, and a password written only to
    // users_ + the cfg file would not survive the next seed anyway. Fail
    // closed, never pretend.
    if (!credential_change_owner_)
        return yuzu::server::CredentialChangeOutcome{};
    // The ONE transaction (credential_change_owner.hpp). No mu_ is held across
    // it — the file-wide "never hold mu_ across a DB call" discipline, which is
    // also what keeps recheck_role_after_credential_check's mu_-inside-row-lock
    // acquisition deadlock-free against this owner's row lock.
    auto outcome = credential_change_owner_->commit(request);
    if (outcome.result == yuzu::server::CredentialChangeResult::kStoreUnavailable) {
        // As for an MFA disable below: the change, with its session delete, may have landed.
        std::unique_lock lock(mu_);
        end_user_sessions_locked(request.username);
        return outcome;
    }
    if (outcome.result != yuzu::server::CredentialChangeResult::kOk)
        return outcome;
    // Post-commit cache refresh. Credentials only (.role untouched, so the
    // role_version lockstep invariant needs no new stamp); an uncached username
    // stays uncached (find_user_or_hydrate is DB-first in this mode). Every
    // in-memory session of the account goes too — the durable rows were deleted
    // in the transaction and the bumped write-generation makes every OTHER
    // replica drop its cached copies on its next refresh.
    std::unique_lock lock(mu_);
    if (auto it = users_.find(request.username); it != users_.end()) {
        it->second.hash_hex = request.new_hash_hex;
        it->second.salt_hex = request.new_salt_hex;
    }
    end_user_sessions_locked(request.username);
    return outcome;
}

// ── MFA factor clear (#6079 PR 2c) ──────────────────────────────────────────

yuzu::server::MfaDisableOutcome
AuthManager::commit_mfa_disable(const yuzu::server::MfaDisableRequest& request) {
    // No owner (cfg-file-only mode, or a server wired without Postgres): there is
    // no durable factor to clear. Fail closed, never pretend; nothing is written.
    // (A default outcome is kStoreUnavailable.)
    if (!mfa_disable_owner_)
        return yuzu::server::MfaDisableOutcome{};
    // The ONE transaction (mfa_disable_owner.hpp). No mu_ is held across it, same
    // discipline as commit_password_change.
    auto outcome = mfa_disable_owner_->commit(request);
    if (outcome.result == yuzu::server::MfaDisableResult::kStoreUnavailable) {
        // The connection can be lost exactly at COMMIT after everything landed, so the
        // factor clear and the durable session delete may have committed even though the
        // owner cannot say so. Drop this replica's cached sessions of the account anyway:
        // the over-invalidation is idempotent (a session that is still valid re-reads its
        // durable row on its next request). The other non-kOk results wrote nothing and
        // keep the cache untouched.
        std::unique_lock lock(mu_);
        end_user_sessions_locked(request.username);
        return outcome;
    }
    if (outcome.result != yuzu::server::MfaDisableResult::kOk)
        return outcome;
    // Post-commit cache work only: the durable session rows were already deleted
    // (and the write-generation bumped) inside the transaction, so this is NOT a
    // second durable wipe. Drop this replica's in-memory sessions of the account
    // unless the owner skipped the session delete (an un-enrolled account under
    // `end_sessions_if_not_enrolled = false`), where those sessions stay valid.
    // users_ carries no MFA state, so nothing else is cached here.
    if (outcome.was_enrolled || request.end_sessions_if_not_enrolled) {
        std::unique_lock lock(mu_);
        end_user_sessions_locked(request.username);
    }
    return outcome;
}

std::size_t AuthManager::report_stale_cfg_credentials() {
    // #5274 boot signal: with AuthDB wired the cfg file is seed-only — the
    // stored credential always wins (find_user_or_hydrate is DB-first). A cfg
    // entry whose hash differs from its auth.users row is therefore DEAD
    // credential material an operator may still believe is live (e.g. after
    // an in-product password change, the old cfg hash keeps being re-seeded
    // into users_ at every boot). Say so, by name, once per boot.
    if (!auth_db_)
        return 0;
    std::vector<std::pair<std::string, std::string>> cfg_entries;
    {
        std::shared_lock lock(mu_);
        cfg_entries.reserve(users_.size());
        for (const auto& [name, entry] : users_)
            cfg_entries.emplace_back(name, entry.hash_hex);
    }
    std::size_t stale = 0;
    for (const auto& [name, cfg_hash] : cfg_entries) {
        auto row = auth_db_->get_user(name); // PG I/O outside mu_
        if (!row) {
            if (row.error() == yuzu::server::AuthDBError::UserNotFound) {
                // #5343: a cfg entry with no auth.users row can never sign in
                // (the cfg is seed-only; only the first admin is provisioned).
                // Typical sources: a pre-0.15.0 install's second first-run
                // account / installer /OPERATOR_USER entry that was never
                // provisioned, or an account since deleted. Not counted as
                // "stale" (nothing in the store to shadow), and no new gauge.
                spdlog::warn("#5343 boot check: cfg entry '{}' has no auth.users row (never "
                             "provisioned - #5343 - or since deleted); cfg is seed-only so it "
                             "cannot sign in; remove the line, create the account in Settings "
                             "> User Management",
                             name);
            } else if (row.error() != yuzu::server::AuthDBError::InvalidUsername) {
                spdlog::warn("#5274 boot check: could not read auth.users row for cfg user '{}' "
                             "(store error) - stale-credential check skipped for it",
                             ::yuzu::log_key_token(name));
            }
            continue; // no row: the cfg entry is not shadowing anything
        }
        if (!constant_time_compare(row->hash_hex, cfg_hash)) {
            ++stale;
            spdlog::warn("#5274 cfg is seed-only; stored credential wins: yuzu-server.cfg still "
                         "carries a DIFFERENT (stale) password hash for '{}' than the auth store. "
                         "That cfg password no longer signs in; remove or rotate the cfg entry so "
                         "nobody relies on it",
                         name);
        }
    }
    if (metrics_)
        metrics_->gauge("yuzu_auth_cfg_credentials_stale").set(static_cast<double>(stale));
    return stale;
}

std::expected<Role, AuthManager::GetUserRoleError>
AuthManager::get_user_role(const std::string& username) const {
    // Gate 3 governance BLOCKING finding (cpp-safety), fix shape confirmed via
    // Sol/codex opine: this was a pure `users_` cache read with NO AuthDB
    // fallback at all - completely independent of authenticate()/
    // verify_password(), which #4020's other fixes never reach from here.
    // `auth_routes.cpp`'s legacy API-token session synthesis calls this
    // EVERY request (`synth.role = get_user_role(principal_id).value_or(user)`)
    // - its own adjacent (pre-existing, not written by this change) comment
    // already asserts the intent ("queries the current role on every call, so
    // a creator who's been demoted... will produce a user-role session"),
    // which the cache-only implementation never actually delivered. A
    // DEMOTED user's still-valid token (tokens are NOT revoked on a role
    // change, by design - the documented contract is "inherits the creator's
    // CURRENT role", not "frozen at mint time") kept resolving to their
    // pre-demotion role indefinitely on any manager whose cache was ever
    // warmed for that username.
    //
    // (Removal is a narrower residual: production's actual user-deletion
    // paths - the dashboard DELETE and SCIM deprovision, both via
    // deprovision_revoke.hpp/ADR-2001 - already revoke a removed principal's
    // API tokens credentials-FIRST, before AuthManager::remove_user() is ever
    // called, so a removed user's token already fails validation before
    // reaching this method in production. This fix does not depend on that
    // and also covers removal for any future/direct caller of remove_user()
    // that bypasses the orchestrator.)
    //
    // Fix: when AuthDB is configured, this is now ALWAYS authoritative - no
    // cache read, no cache fallback on a miss or a store error (falling back
    // to `users_` on a DB error would silently reopen the exact stale-
    // privilege gap this exists to close, the one time it matters most:
    // while the store degrades). `users_`/`mu_` need no change - a `const`
    // method may freely call through the already-non-const-pointee `AuthDB*`.
    // Config-file mode (no `auth_db_`) is unchanged: the cache IS the truth
    // there, exactly as before.
    //
    // Cost (deliberately accepted for this P0, not silently overlooked): an
    // unconditional PG round-trip on every legacy-API-token-authenticated
    // request - this repo's session/token validation paths use generation-
    // gated or TTL caches specifically to avoid this class of cost, and this
    // method does not. A per-entry TTL was considered and rejected here: it
    // would convert a correctness BLOCKING closure into an explicitly-
    // accepted stale-privilege window, and adds refresh/single-flight/outage
    // semantics not worth inventing under this fix's time budget. If
    // profiling later shows this cost matters, the durable answer is a
    // generation-gated cache modeled on SessionStore/RbacStore (~1s
    // propagation, single-flight refresh, mutation-time generation bump) -
    // not a bare TTL.
    if (auth_db_) {
        auto db_user = auth_db_->get_user(username);
        if (!db_user) {
            // Gate 3 re-review follow-up (cpp-expert + authdb, converged): log
            // a genuine store error distinctly from a plain not-found, so a PG
            // outage - which floors every legacy-token session to Role::user
            // (auth_routes.cpp's `.value_or(Role::user)`) and, since #4068,
            // makes the Settings create/role-change routes and SCIM
            // active:false answer 503 - leaves an
            // operational trail instead of zero diagnostic signal - mirrors
            // find_user_or_hydrate's own UserNotFound-vs-DbError split in this
            // same file.
            // Gate 2/4 re-review follow-up (security-guardian + authdb,
            // converged): InvalidUsername (get_user()'s own input-validation
            // rejection, #2755e3871) is a rejected-shape input, not a store
            // health signal - bucket it with UserNotFound so a real attack
            // attempt is never logged as a false store-error, masking a
            // genuine outage during exactly that attack.
            if (db_user.error() != yuzu::server::AuthDBError::UserNotFound &&
                db_user.error() != yuzu::server::AuthDBError::InvalidUsername) {
                // Asked on every request that resolves a role while an outage lasts, so the
                // line is at most one a minute; the counter below counts every failure.
                static RefusalLogThrottle store_error_log_throttle;
                if (store_error_log_throttle.should_warn("get_user_role_store_error"))
                    spdlog::error("get_user_role: AuthDB lookup for '{}' failed (store error, "
                                  "not a genuine miss) - returning DbError",
                                  ::yuzu::log_key_token(username));
                // Gate 5 chaos-injector CH-3/UP-6 follow-up: a log line alone is
                // invisible exactly while the store is already stressed. The
                // counter stays (auth_routes.cpp's legacy-token synthesis still
                // floors to Role::user on DbError and has no other signal);
                // since #4068 the error channel ALSO lets every other caller
                // respond to a store error explicitly instead of reading it as
                // "not found".
                if (metrics_)
                    metrics_->counter("yuzu_auth_get_user_role_store_error_total").increment();
                return std::unexpected(GetUserRoleError::DbError);
            }
            return std::unexpected(GetUserRoleError::NotFound);
        }
        return db_user->role;
    }
    std::shared_lock lock(mu_);
    auto it = users_.find(username);
    if (it == users_.end())
        return std::unexpected(GetUserRoleError::NotFound);
    return it->second.role;
}

UpdateRoleOutcome AuthManager::update_role_checked(const std::string& username, Role new_role) {
    if (auth_db_) {
        // FAIL CLOSED, same as remove_user_checked: never the unguarded AuthDB::update_role.
        if (lifecycle_guard_unwired(true, rbac_store_ != nullptr)) {
            spdlog::error("AuthManager::update_role_checked('{}'): the last-Administrator guard "
                          "is not wired (no RbacStore) - refusing to change the role without it",
                          ::yuzu::log_key_token(username));
            note_lifecycle_store_failure("set_role");
            return UpdateRoleOutcome::StoreFailure; // nothing was attempted: no eviction
        }
        // The guarded write FIRST, with no lock held (see remove_user_checked).
        const auto res = rbac_store_->set_local_role(username, new_role);
        using Kind = LocalRoleChangeResult::Kind;
        switch (res.kind) {
        case Kind::kNotFound:
            spdlog::warn("update_role: user not found: '{}'", ::yuzu::log_key_token(username));
            return UpdateRoleOutcome::NotFound;
        case Kind::kLastAdministratorRefused:
            return UpdateRoleOutcome::LastAdministratorRefused; // nothing changed
        case Kind::kInactivePromotionRefused:
            spdlog::warn("update_role: refusing to promote inactive account '{}'", ::yuzu::log_key_token(username));
            return UpdateRoleOutcome::InactivePromotionRefused;
        case Kind::kStoreFailure:
            spdlog::error("AuthManager::update_role_checked: guarded role write for '{}' failed: {}",
                          ::yuzu::log_key_token(username), ::yuzu::log_key_token(res.err));
            note_lifecycle_store_failure("set_role");
            // The write MAY have committed (a lost COMMIT ack): do not keep serving the cached
            // role or a session minted at the old one. Fail toward re-authentication.
            evict_target_after_indeterminate_write(username);
            return UpdateRoleOutcome::StoreFailure;
        case Kind::kChanged:
        case Kind::kUnchanged:
            break; // the row now holds new_role: refresh caches and sessions below
        }

        // In-memory cache/session cleanup is a best-effort side effect only for the cache
        // lookup's return value: on a cold-booted server users_ may never have been warmed for
        // this username even though the DB row existed and was just updated, and reporting that
        // as failure would be false (e.g. an unaudited SCIM role recompute after restart). The
        // DB write is authoritative - same pattern as remove_user_checked. Also runs for
        // Unchanged, so a repeat call re-runs the session wipe (no route-level retry is promised:
        // see `UpdateRoleOutcome::UpdatedSessionWipeFailed`).
        std::unique_lock lock(mu_);
        auto it = users_.find(username);
        if (it != users_.end()) {
            it->second.role = new_role;
            it->second.role_version = next_role_version_(); // keeps .role/.role_version paired - see UserEntry::role_version's doc
        }

        // Invalidate sessions so the user picks up the new role on next login
        // Prevents stale session role from granting old privileges
        end_user_sessions_locked(username);
        lock.unlock();
        // TEST-ONLY seam (see set_between_local_erase_and_wipe_hook_for_test's doc); no lock held.
        if (between_local_erase_and_wipe_hook_for_test_)
            between_local_erase_and_wipe_hook_for_test_();
        // Fail closed on a durable-wipe error: a demoted user's higher-role session must not
        // survive a lost durable delete (see the helper). The role IS changed by now. The cache is
        // dropped again after the wipe for a validation that straddled it. That closes the gap
        // only when the wipe persisted: after a FAILED wipe the row survives, so a later cold
        // read can re-cache the stale-role session (the existing "role stale after a failed
        // wipe" case, not addressed here).
        if (!wipe_user_sessions_then_drop_cache(username)) {
            spdlog::error("AuthManager::update_role_checked: durable session wipe for '{}' failed "
                          "(the role IS changed)",
                          ::yuzu::log_key_token(username));
            return UpdateRoleOutcome::UpdatedSessionWipeFailed;
        }
        return UpdateRoleOutcome::Updated;
    }

    std::unique_lock lock(mu_);
    auto it = users_.find(username);
    if (it == users_.end()) {
        return UpdateRoleOutcome::NotFound;
    }
    it->second.role = new_role;
    it->second.role_version = next_role_version_(); // keeps .role/.role_version paired, same as the AuthDB-backed branch above

    // Invalidate sessions so the user picks up the new role on next login
    // Prevents stale session role from granting old privileges
    end_user_sessions_locked(username);

    lock.unlock();
    // TEST-ONLY seam (see set_between_local_erase_and_wipe_hook_for_test's doc); no lock held.
    if (between_local_erase_and_wipe_hook_for_test_)
        between_local_erase_and_wipe_hook_for_test_();
    if (!wipe_user_sessions_then_drop_cache(username)) // no-op (true) w/o store
        return UpdateRoleOutcome::UpdatedSessionWipeFailed;
    save_config();

    return UpdateRoleOutcome::Updated;
}

bool AuthManager::update_role(const std::string& username, Role new_role) {
    return update_role_checked(username, new_role) == UpdateRoleOutcome::Updated;
}

// ── Shared group→role resolution ────────────────────────────────────────────

Role resolve_role_from_groups(const std::vector<std::string>& groups,
                              const std::string& admin_group) {
    // Determine role: admin if the caller's IdP-attested groups contain the
    // configured admin group. Security (C3 fix, later mirrored for SAML):
    // admin role ONLY through explicit group membership. Do NOT match on
    // email/display_name/NameID — these are attacker-controlled values that
    // ride in the same claims/assertion.
    Role role = Role::user;
    if (!admin_group.empty()) {
        for (const auto& gid : groups) {
            if (gid == admin_group) {
                role = Role::admin;
                break;
            }
        }
    }
    return role;
}

// ── OIDC session creation ───────────────────────────────────────────────────

std::string AuthManager::create_oidc_session(const std::string& display_name,
                                             const std::string& email, const std::string& oidc_sub,
                                             const std::string& iss,
                                             const std::vector<std::string>& groups,
                                             const std::string& admin_group_id,
                                             std::chrono::system_clock::time_point mfa_verified_at,
                                             std::string* resolved_admin_group) {
    Role role = resolve_role_from_groups(groups, admin_group_id);
    if (resolved_admin_group)
        *resolved_admin_group = role == Role::admin ? admin_group_id : std::string{};

    // #1837 — the STABLE authorization principal is `iss` + `sub`, never a
    // display name. `sub` is only guaranteed unique per-issuer (RFC 7519),
    // and a display name is a mutable, IdP-editable label two users can
    // share — keying on it let two same-named users collide onto one
    // principal, which #1832's RBAC reconcile then makes destructive
    // (one user's login can delete the other's group memberships).
    // ADR-2001 §5 — built through the single shared helper (never hand-built
    // here) so a future deprovision-time resolver reconstructing this same
    // string cannot silently drift from the mint site.
    const std::string stable_username = yuzu::server::oidc::oidc_principal_id(iss, oidc_sub);
    const std::string resolved_display = display_name.empty() ? email : display_name;

    auto token = generate_session_token();
    yuzu::server::SessionWriteParams params;
    params.username = stable_username;
    params.display_name = resolved_display;
    params.role = role_to_string(role);
    params.auth_source = "oidc";
    params.oidc_sub = oidc_sub;
    params.session_lifetime_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(kSessionDuration).count();
    // The MFA proof is the IdP's asserted instant (an absolute, not a local
    // authoring) — pass it through; the epoch sentinel maps to 0 (no proof).
    params.mfa_verified_ms_abs = ms_from_tp(mfa_verified_at);
    if (!persist_new_session(token, params)) {
        spdlog::error("create_oidc_session: durable persist failed for '{}'",
                      ::yuzu::log_key_token(stable_username));
        return {}; // fail-safe empty token (ADR-0007)
    }

    // Display name, email, sub and `iss` are IdP-controlled: fold the LOG copies only (a line
    // break in one would forge a second log line). The session and the stored row keep the
    // original bytes.
    spdlog::info("OIDC session created for '{}' (display={}, email={}, sub={}, role={})",
                 ::yuzu::log_key_token(stable_username), ::yuzu::log_key_token(resolved_display),
                 ::yuzu::log_key_token(email), ::yuzu::log_key_token(oidc_sub),
                 role_to_string(role));
    return token;
}

bool AuthManager::clear_sso_admin_fact(const std::string& principal,
                                       SsoAdminFactChange* fact_change) {
    if (!auth_db_)
        return true;
    auto result = auth_db_->clear_sso_admin_fact(principal);
    if (!result) {
        if (result.error() == yuzu::server::AuthDBError::InvalidUsername)
            return true; // no row can exist
        if (metrics_)
            metrics_->counter("yuzu_auth_sso_admin_fact_write_total", {{"result", "failed"}})
                .increment();
        return false;
    }
    if (fact_change)
        *fact_change = std::move(*result);
    return true;
}

// #1852, #5182: see the header doc for the outcome and lock-ordering contract.
SsoProvisionOutcome AuthManager::provision_sso_identity(const std::string& principal,
                                                        const std::string& iss,
                                                        const std::string& sub,
                                                        const std::string& display_name,
                                                        const std::string& idp_admin_group,
                                                        SsoAdminFactChange* fact_change) {
    if (!auth_db_) {
        // Legacy config-file-only deployment: no durable store to provision into. Not an
        // error: elevation is unreachable for this deployment mode regardless (POST
        // /api/v1/elevate 503s without auth_db_ptr()).
        return SsoProvisionOutcome::kOk;
    }
    const auto count_fact = [this](const char* result) {
        if (metrics_)
            metrics_->counter("yuzu_auth_sso_admin_fact_write_total", {{"result", result}})
                .increment();
    };
    auto result =
        auth_db_->upsert_sso_identity(principal, iss, sub, display_name, "oidc", idp_admin_group);
    if (!result) {
        if (result.error() == yuzu::server::AuthDBError::InvalidUsername) {
            spdlog::warn("provision_sso_identity failed for '{}': error={} (the principal id is "
                         "not storable; no durable row exists and the sign-in proceeds)",
                         ::yuzu::log_key_token(principal), static_cast<int>(result.error()));
            return SsoProvisionOutcome::kInvalidPrincipal;
        }
        spdlog::error("provision_sso_identity failed for '{}': error={} (the sign-in is refused)",
                      ::yuzu::log_key_token(principal), static_cast<int>(result.error()));
        count_fact("failed");
        return SsoProvisionOutcome::kWriteFailed;
    }
    // What the row holds now, not what was asked: an inactive or newer row discards an assertion.
    count_fact(result->stored_group.empty() ? "cleared" : "asserted");
    if (fact_change)
        *fact_change = std::move(*result);
    // governance round (sec-LOW/UP-5) — observable IdP-provisioning volume.
    // Every successful login re-runs this upsert (it is also the re-login
    // refresh path, not just first-provision), so a sustained spike is a
    // signal worth alerting on: either a legitimate onboarding wave or an
    // IdP-side provisioning flood/credential-stuffing sweep against the SSO
    // login path.
    if (metrics_) {
        metrics_->counter("yuzu_auth_sso_provision_total", {{"source", "oidc"}}).increment();
    }
    return SsoProvisionOutcome::kOk;
}

SsoProvisionOutcome AuthManager::provision_saml_identity(const std::string& principal,
                                                         const std::string& entity_id,
                                                         const std::string& name_id,
                                                         const std::string& display_name) {
    if (!auth_db_)
        return SsoProvisionOutcome::kOk; // no durable store to provision into (see the OIDC twin)
    auto result = auth_db_->upsert_sso_identity(principal, entity_id, name_id, display_name,
                                                "saml", std::string());
    if (!result) {
        if (result.error() == yuzu::server::AuthDBError::InvalidUsername) {
            spdlog::warn("provision_saml_identity failed for '{}': error={} (the principal id is "
                         "not storable; no durable row exists and the sign-in proceeds)",
                         ::yuzu::log_key_token(principal), static_cast<int>(result.error()));
            return SsoProvisionOutcome::kInvalidPrincipal;
        }
        spdlog::error("provision_saml_identity failed for '{}': error={} (the sign-in is refused)",
                      ::yuzu::log_key_token(principal), static_cast<int>(result.error()));
        return SsoProvisionOutcome::kWriteFailed;
    }
    if (metrics_)
        metrics_->counter("yuzu_auth_sso_provision_total", {{"source", "saml"}}).increment();
    return SsoProvisionOutcome::kOk;
}

// ── SAML session creation ───────────────────────────────────────────────────

std::string AuthManager::create_saml_session(const std::string& name_id,
                                             const std::string& entity_id,
                                             const std::vector<std::string>& groups,
                                             const std::string& admin_group,
                                             const std::string& saml_display_name,
                                             const std::string& saml_email) {
    // NB (HA WS-1/1a rebase): no top-level `mu_` lock here — the write-through
    // goes through persist_new_session(), which takes `mu_` internally; a
    // top-level lock would deadlock it. The SAML display-name/email params are
    // dev's #3698 attribute-parsing feature, merged with this store integration.
    // ADR-2001 PR4a — the STABLE authorization principal is
    // `saml_principal_id(entity_id, name_id)`, mirroring #1837's OIDC split
    // exactly (`oidc_principal_id(iss, sub)`): a NameID is only guaranteed
    // unique per-IdP, so a bare NameID is unsafe as the durable RBAC/session
    // key (SAML doesn't sync to rbac_store yet, so the display-name-
    // collision risk #1837 closes for OIDC is still dormant here — see
    // docs/auth-architecture.md "Stable principal vs. display name" — but
    // the cross-IdP NameID-reuse risk this closes is live from PR4a
    // onward). `username` becomes the stable principal; `display_name`
    // is the name attribute when the assertion has one, else the raw NameID, never the
    // email (human-readable rendering only). Built through
    // the single shared builder (saml_principal.hpp) — never hand-built
    // here — so a future deprovision-time resolver reconstructing this same
    // string cannot silently drift from this mint site
    // (deprovision_revoke.cpp).
    Role role = resolve_role_from_groups(groups, admin_group);

    const std::string stable_username = yuzu::server::saml::saml_principal_id(entity_id, name_id);

    // Display-name derivation mirrors OIDC's `create_oidc_session` exactly:
    // prefer the parsed name attribute, else the parsed email, else the raw
    // NameID (the pre-attributes behaviour, so a SAML deployment that never
    // configures --saml-name-attribute/--saml-email-attribute renders exactly
    // as before). `display_name` is UI/audit-detail only, NEVER authz
    // (auth_types.hpp Session contract), and `saml_email` — like OIDC — is used only
    // as a display fallback + logged, never written to the account row (it is only the session's
    // display name for the life of that session).
    const std::string resolved_display =
        !saml_display_name.empty() ? saml_display_name
                                   : (!saml_email.empty() ? saml_email : name_id);

    auto token = generate_session_token();
    yuzu::server::SessionWriteParams params;
    params.username = stable_username;
    params.display_name = resolved_display;
    params.role = role_to_string(role);
    params.auth_source = "saml";
    params.session_lifetime_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(kSessionDuration).count();
    if (!persist_new_session(token, params)) {
        spdlog::error("create_saml_session: durable persist failed for '{}'", ::yuzu::log_key_token(stable_username));
        return {}; // fail-safe empty token (ADR-0007)
    }

    // NameID, display name and email are IdP-controlled: fold the LOG copies only.
    spdlog::info("SAML session created for '{}' (display={}, email={}, role={})",
                 ::yuzu::log_key_token(stable_username), ::yuzu::log_key_token(resolved_display),
                 ::yuzu::log_key_token(saml_email), role_to_string(role));
    return token;
}

// ── Enrollment tokens (Tier 2) ──────────────────────────────────────────────

std::string AuthManager::sha256_hex(const std::string& input) {
    // Reuse PBKDF2 with 1 iteration and empty salt for a simple SHA-256 hash.
    // This is fine for token hashing (tokens are already high-entropy).
    constexpr int kKeyLen = 32;
    std::vector<uint8_t> derived(kKeyLen);

#ifdef _WIN32
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    auto status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (!BCRYPT_SUCCESS(status)) {
        throw std::runtime_error("BCryptOpenAlgorithmProvider failed for SHA-256");
    }

    BCRYPT_HASH_HANDLE hHash = nullptr;
    status = BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0);
    if (!BCRYPT_SUCCESS(status)) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        throw std::runtime_error("BCryptCreateHash failed");
    }

    status = BCryptHashData(hHash, reinterpret_cast<PUCHAR>(const_cast<char*>(input.data())),
                            static_cast<ULONG>(input.size()), 0);
    if (!BCRYPT_SUCCESS(status)) {
        BCryptDestroyHash(hHash);
        BCryptCloseAlgorithmProvider(hAlg, 0);
        throw std::runtime_error("BCryptHashData failed");
    }

    status = BCryptFinishHash(hHash, derived.data(), static_cast<ULONG>(derived.size()), 0);
    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    if (!BCRYPT_SUCCESS(status)) {
        throw std::runtime_error("BCryptFinishHash failed");
    }
#else
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx)
        throw std::runtime_error("EVP_MD_CTX_new failed");

    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1 ||
        EVP_DigestUpdate(ctx, input.data(), input.size()) != 1 ||
        EVP_DigestFinal_ex(ctx, derived.data(), nullptr) != 1) {
        EVP_MD_CTX_free(ctx);
        throw std::runtime_error("EVP SHA-256 digest failed");
    }
    EVP_MD_CTX_free(ctx);
#endif

    return bytes_to_hex(derived);
}

// ── Enrollment tokens + pending agents (WS-6 6.2): AuthDB-only, fail-closed ──

void AuthManager::note_enrollment_store_degrade(const char* op, const char* reason) const {
    if (metrics_)
        metrics_->counter("yuzu_auth_enrollment_store_degrade_total",
                          {{"op", op}, {"reason", reason}})
            .increment();
}

template <typename R, typename Fn>
std::expected<R, StoreError> AuthManager::enrollment_store_call(const char* op, Fn&& fn) {
    yuzu::server::AuthDB* db = auth_db_;
    if (db == nullptr) {
        // No store attached (shutdown's set_auth_db(nullptr), or never wired):
        // fail CLOSED with the same typed outage a PG failure yields — never an
        // empty/absent/rejected value, never a memory fallback.
        note_enrollment_store_degrade(op, "no_store");
        return std::unexpected(StoreError::Unavailable);
    }
    std::expected<R, StoreError> r = std::forward<Fn>(fn)(*db);
    if (!r && r.error() != StoreError::InvalidInput && r.error() != StoreError::CharsetRefused) {
        note_enrollment_store_degrade(op, r.error() == StoreError::Unavailable
                                              ? "pool_acquire_timeout"
                                              : "query_error");
    }
    return r;
}

std::expected<CreatedEnrollmentToken, StoreError>
AuthManager::create_enrollment_token(const std::string& label, int max_uses,
                                     std::chrono::seconds ttl, const std::string& created_by) {
    return enrollment_store_call<CreatedEnrollmentToken>(
        "create_token", [&](yuzu::server::AuthDB& db) {
            return db.create_token(label, max_uses, ttl, created_by);
        });
}

std::expected<ConsumeEnrollResult, StoreError>
AuthManager::consume_and_enroll(std::string_view raw_token, const std::string& agent_id,
                                const std::string& hostname, const std::string& os,
                                const std::string& arch, const std::string& agent_version,
                                bool enforce_new_id_charset, bool require_single_use) {
    return enrollment_store_call<ConsumeEnrollResult>(
        "consume", [&](yuzu::server::AuthDB& db) {
            return db.consume_and_enroll(raw_token, agent_id, hostname, os, arch, agent_version,
                                         enforce_new_id_charset, require_single_use);
        });
}

std::expected<std::vector<EnrollmentToken>, StoreError> AuthManager::list_enrollment_tokens() {
    return enrollment_store_call<std::vector<EnrollmentToken>>(
        "list_tokens", [](yuzu::server::AuthDB& db) { return db.list_tokens(); });
}

std::expected<bool, StoreError> AuthManager::revoke_enrollment_token(const std::string& token_id) {
    return enrollment_store_call<bool>(
        "revoke_token", [&](yuzu::server::AuthDB& db) { return db.revoke_token(token_id); });
}

std::string pending_status_to_string(PendingStatus s) {
    switch (s) {
    case PendingStatus::pending:
        return "pending";
    case PendingStatus::approved:
        return "approved";
    case PendingStatus::denied:
        return "denied";
    }
    return "unknown";
}

namespace {
PendingAgent make_pending(const std::string& agent_id, const std::string& hostname,
                          const std::string& os, const std::string& arch,
                          const std::string& agent_version) {
    PendingAgent pa;
    pa.agent_id = agent_id;
    pa.hostname = hostname;
    pa.os = os;
    pa.arch = arch;
    pa.agent_version = agent_version;
    pa.status = PendingStatus::pending;
    return pa;
}
} // namespace

std::expected<bool, StoreError>
AuthManager::add_pending_agent(const std::string& agent_id, const std::string& hostname,
                               const std::string& os, const std::string& arch,
                               const std::string& agent_version, bool enforce_new_id_charset) {
    return enrollment_store_call<bool>("add_pending", [&](yuzu::server::AuthDB& db) {
        return db.add_pending(make_pending(agent_id, hostname, os, arch, agent_version),
                              enforce_new_id_charset);
    });
}

std::expected<bool, StoreError>
AuthManager::ensure_enrolled(const std::string& agent_id, const std::string& hostname,
                             const std::string& os, const std::string& arch,
                             const std::string& agent_version, const std::string& by,
                             bool enforce_new_id_charset) {
    return enrollment_store_call<bool>("ensure_enrolled", [&](yuzu::server::AuthDB& db) {
        return db.ensure_enrolled(make_pending(agent_id, hostname, os, arch, agent_version), by,
                                  enforce_new_id_charset);
    });
}

std::expected<std::optional<PendingStatus>, StoreError>
AuthManager::get_pending_status(const std::string& agent_id) {
    return enrollment_store_call<std::optional<PendingStatus>>(
        "pending_status", [&](yuzu::server::AuthDB& db) { return db.pending_status(agent_id); });
}

std::expected<std::vector<PendingAgent>, StoreError> AuthManager::list_pending_agents() {
    return enrollment_store_call<std::vector<PendingAgent>>(
        "list_pending", [](yuzu::server::AuthDB& db) { return db.list_pending(); });
}

std::expected<PendingTransitionOutcome, StoreError>
AuthManager::approve_pending_agent(const std::string& agent_id, const std::string& principal) {
    return enrollment_store_call<PendingTransitionOutcome>(
        "approve", [&](yuzu::server::AuthDB& db) { return db.approve_pending(agent_id, principal); });
}

std::expected<PendingTransitionOutcome, StoreError>
AuthManager::deny_pending_agent(const std::string& agent_id, const std::string& principal) {
    return enrollment_store_call<PendingTransitionOutcome>(
        "deny", [&](yuzu::server::AuthDB& db) { return db.deny_pending(agent_id, principal); });
}

std::expected<std::vector<std::string>, StoreError>
AuthManager::approve_all_pending_agents(const std::string& principal) {
    return enrollment_store_call<std::vector<std::string>>(
        "bulk_approve",
        [&](yuzu::server::AuthDB& db) { return db.approve_all_pending(principal); });
}

std::expected<std::vector<std::string>, StoreError>
AuthManager::deny_all_pending_agents(const std::string& principal) {
    return enrollment_store_call<std::vector<std::string>>(
        "bulk_deny", [&](yuzu::server::AuthDB& db) { return db.deny_all_pending(principal); });
}

std::expected<RemovePendingOutcome, StoreError>
AuthManager::remove_pending_agent(const std::string& agent_id) {
    return enrollment_store_call<RemovePendingOutcome>(
        "remove", [&](yuzu::server::AuthDB& db) { return db.remove_pending(agent_id); });
}

} // namespace yuzu::server::auth
