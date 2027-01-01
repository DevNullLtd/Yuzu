/**
 * test_certificates_discover_local_dispatcher.cpp -- loads the ACTUAL built certificates plugin via
 * PluginHandle::load, runs its real init() (the cursor key), and drives `discover` through
 * yuzu::agent::LocalDispatcher, so the real per-OS plan executes on the build host. Modelled on
 * test_remote_access_audit_local_dispatcher.cpp and test_app_usage_local_dispatcher.cpp.
 *
 * UNGUARDED TU on all three platforms; only the per-OS assertions inside a test body are #if'd. The live-host
 * cases assert shape and closed vocabularies (a trailer, a coverage row per source touched, well-formed row
 * kinds), never host-specific values: which certificates a CI runner holds is unknown. A host that answers
 * `busy` to the load reading is a valid answer and ends the case early.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - descriptor and actions: the action list without `discover`, a leg declared PLANNED, or the leg levels
 *    changed fail the descriptor case.
 *  - answer: an answer with no trailer, no coverage row for a source it touched, a row kind outside the eleven,
 *    a coverage state or reason outside the closed tables, or a cursor that does not lead to the end fails
 *    the live-host case.
 *  - refusals: an invalid `where` that reads anything, an exit code other than 1, or a forged cursor that is
 *    believed fail the refusal case; `list` and `details` answer as unknown actions.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/action_slot.hpp>
#include <yuzu/agent/kv_store.hpp>
#include <yuzu/agent/plugin_loader.hpp>
#include <yuzu/plugin.h>
#include <yuzu/plugin.hpp>

#include "command_secrets.hpp"
#include "local_dispatcher.hpp"

#include "certificates_discover.hpp"
#include "test_getenv.hpp"
#include "test_helpers.hpp"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <optional>
#include <sstream>
#include <string>
#include <system_error>
#include <vector>

namespace fs = std::filesystem;
namespace cd = yuzu::certificates_discover;
namespace sc = yuzu::shared::cert;

namespace {

constexpr std::size_t kCapture = 32u * 1024 * 1024; // a slice is up to 8 MiB; the default capture cap is 2 MiB

std::vector<std::string> captured_rows(const std::string& captured) {
    std::vector<std::string> out;
    std::istringstream ss(captured);
    std::string line;
    while (std::getline(ss, line)) {
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        if (!line.empty())
            out.push_back(line);
    }
    return out;
}

std::vector<std::string> columns(const std::string& row) {
    std::vector<std::string> out(1);
    for (std::size_t i = 0; i < row.size(); ++i) {
        if (row[i] == '\\' && i + 1 < row.size() && row[i + 1] == '|') {
            out.back() += "\\|";
            ++i;
        } else if (row[i] == '|') {
            out.emplace_back();
        } else {
            out.back() += row[i];
        }
    }
    return out;
}

#if defined(_WIN32)
constexpr const char* kPluginExt = ".dll";
#elif defined(__APPLE__)
constexpr const char* kPluginExt = ".dylib";
#else
constexpr const char* kPluginExt = ".so";
#endif

#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#endif
void require_plugin_or_skip() {
    if (yuzu::test::get_env("MESON_BUILD_ROOT") != nullptr)
        FAIL("certificates plugin library not found under meson test -- the plugin did not build, or "
             "link_depends is not forcing it to build before this test runs");
    WARN("certificates plugin library not found -- skipping the LocalDispatcher round-trip");
}

fs::path find_plugin() {
    const std::string lib_name = std::string{"certificates"} + kPluginExt;
    std::vector<fs::path> candidates;
    if (auto* build_root = yuzu::test::get_env("MESON_BUILD_ROOT"))
        candidates.emplace_back(fs::path{build_root} / "agents" / "plugins" / "certificates" / lib_name);
    candidates.emplace_back(fs::path{"agents"} / "plugins" / "certificates" / lib_name);
    candidates.emplace_back(fs::path{".."} / "agents" / "plugins" / "certificates" / lib_name);
    for (const char* b : {"build-macos", "build-linux", "build-windows"})
        candidates.emplace_back(fs::path{b} / "agents" / "plugins" / "certificates" / lib_name);
    for (const auto& c : candidates)
        if (std::error_code ec; fs::exists(c, ec))
            return c;
    return {};
}
#if defined(_MSC_VER)
#pragma warning(pop)
#endif

struct LoadedPlugin {
    yuzu::agent::PluginHandle handle;
    const YuzuPluginDescriptor* descriptor{nullptr};
};

std::optional<LoadedPlugin> load_plugin() {
    const auto path = find_plugin();
    if (path.empty())
        return std::nullopt;
    auto loaded = yuzu::agent::PluginHandle::load(path);
    if (!loaded)
        return std::nullopt;
    const auto* d = loaded->descriptor();
    if (!d)
        return std::nullopt;
    return LoadedPlugin{std::move(*loaded), d};
}

yuzu::agent::LocalDispatcher::Result run(const LoadedPlugin& plugin, std::string_view action,
                                         std::vector<std::pair<std::string, std::string>> params = {}) {
    std::vector<YuzuParam> raw;
    for (const auto& [k, v] : params)
        raw.push_back({k.c_str(), v.c_str()});
    yuzu::agent::LocalDispatcher dispatcher;
    return dispatcher.run(plugin.descriptor, action, raw, kCapture);
}

} // namespace

TEST_CASE("certificates plugin: discover is declared on all three legs and listed with the other actions",
          "[certificates_discover][descriptors]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const auto* d = plugin->descriptor;
    REQUIRE(d->actions != nullptr);
    std::vector<std::string> actions;
    for (const char* const* a = d->actions; *a != nullptr; ++a)
        actions.emplace_back(*a);
    CHECK(actions == std::vector<std::string>{"discover", "login_keychain", "protocols", "scan", "walk", "delete"});
    CHECK(d->action_descriptor_count == 6);
    const YuzuActionDescriptor* found = nullptr;
    for (std::size_t i = 0; i < d->action_descriptor_count; ++i)
        if (std::string_view{d->action_descriptors[i].action} == "discover")
            found = &d->action_descriptors[i];
    REQUIRE(found != nullptr);
    CHECK(found->linux_leg.support == YUZU_SUPPORT_CONSTRAINED); // the TPM source is never read
    CHECK(found->linux_leg.rung == 1);
    CHECK(found->macos_leg.support == YUZU_SUPPORT_CONSTRAINED);
    CHECK(found->macos_leg.rung == 1);
    CHECK(found->windows_leg.support == YUZU_SUPPORT_CONSTRAINED);
    CHECK(found->windows_leg.rung == 1);
    CHECK(found->macos_leg.mechanism != nullptr);
    CHECK(found->windows_leg.mechanism != nullptr);
    CHECK(found->linux_leg.mechanism != nullptr);
    // the text of each leg names the SSH read, and the OpenPGP read where there is a system keyring location
    for (const auto* leg : {&found->linux_leg, &found->macos_leg, &found->windows_leg})
        CHECK(std::string_view(leg->mechanism).find("SSH") != std::string_view::npos);
    CHECK(std::string_view(found->linux_leg.mechanism).find("OpenPGP") != std::string_view::npos);
    for (const auto* leg : {&found->macos_leg, &found->windows_leg})
        CHECK(std::string_view(leg->fallback).find("no system OpenPGP keyring location is read") != std::string_view::npos);
}

TEST_CASE("certificates plugin: login_keychain is its one session action, for macOS, and unsupported elsewhere",
          "[certificates_login_keychain][descriptors]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const auto* d = plugin->descriptor;
    REQUIRE(d->session_actions != nullptr);
    REQUIRE(d->session_action_count == 1);
    CHECK(std::string_view{d->session_actions[0].action} == "login_keychain");
    CHECK(d->session_actions[0].os_mask == YUZU_SESSION_OS_MACOS);
    CHECK(d->session_actions[0].deadline_seconds == 90);
    CHECK(d->session_actions[0].deferred_collector == nullptr);

    const YuzuActionDescriptor* found = nullptr;
    for (std::size_t i = 0; i < d->action_descriptor_count; ++i)
        if (std::string_view{d->action_descriptors[i].action} == "login_keychain")
            found = &d->action_descriptors[i];
    REQUIRE(found != nullptr);
    CHECK(found->macos_leg.support == YUZU_SUPPORT_CONSTRAINED);
    CHECK(found->macos_leg.rung == 1);
    CHECK(found->linux_leg.support == YUZU_SUPPORT_UNSUPPORTED);
    CHECK(found->windows_leg.support == YUZU_SUPPORT_UNSUPPORTED);
}

TEST_CASE("certificates plugin: list, details and any other name are unknown actions",
          "[certificates_discover][dispatcher]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    for (const char* name : {"no_such_action", "list", "details"}) {
        const auto r = run(*plugin, name);
        CHECK(r.rc == 1);
        CHECK(captured_rows(r.captured) == std::vector<std::string>{std::string("unknown action: ") + name});
    }
}

TEST_CASE("certificates plugin: an invalid request or a forged cursor is refused, with exit code 1 and no read",
          "[certificates_discover][dispatcher]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    yuzu::agent::StandalonePluginContext ctx("certificates", {});
    REQUIRE(plugin->descriptor->init(ctx.get()) == 0);
    const auto refuse = [&](std::vector<std::pair<std::string, std::string>> params, std::string_view reason) {
        const auto r = run(*plugin, "discover", std::move(params));
        CHECK(r.rc == 1);
        const auto rows = captured_rows(r.captured);
        REQUIRE(rows.size() == 1); // the trailer alone: nothing was read
        INFO(rows[0]);
        CHECK(rows[0].starts_with("discover|invalid|" + std::string(reason) + "|seq=0|q="));
    };
    refuse({{"where", "x509.key.bits near 5"}}, "unknown_operator");
    refuse({{"where", "x509.subject_name lt a"}}, "operator_not_for_type");
    refuse({{"source_kinds", "everything"}}, "bad_source_kinds");
    refuse({{"as_of", "yesterday"}}, "bad_as_of");
    refuse({{"expires_within_days", "30"}}, "as_of_required");
    refuse({{"key_bits_below", "lots"}}, "bad_value");
    refuse({{"cursor", "cd1.AAAA.00000000000000000000000000000000"}}, "bad_cursor");
    refuse({{"cursor", "not a token"}}, "bad_cursor");
    plugin->descriptor->shutdown(ctx.get());
}

TEST_CASE("certificates plugin: discover on the build host answers with coverage rows and a trailer, and a cursor resumes it",
          "[certificates_discover][dispatcher]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    yuzu::agent::StandalonePluginContext ctx("certificates", {});
    REQUIRE(plugin->descriptor->init(ctx.get()) == 0);

    // The real plan reads this host's own stores, so what it costs depends on the host: at most TWO slices run,
    // the first and one resumed by its cursor (a host with few certificates ends in the first). The cursor loop
    // to the end, the paging and the replay are proved over fake sources in test_certificates_discover.cpp.
    constexpr std::size_t kMaxSlices = 2;
    std::string cursor;
    std::size_t slices = 0, certs = 0, coverage = 0;
    std::vector<std::string> trailers;
    for (; slices < kMaxSlices; ++slices) {
        std::vector<std::pair<std::string, std::string>> params;
        if (!cursor.empty())
            params.emplace_back("cursor", cursor);
        const auto r = run(*plugin, "discover", params);
        CHECK(r.rc == 0);
        CHECK_FALSE(r.truncated);
        const auto rows = captured_rows(r.captured);
        REQUIRE_FALSE(rows.empty());
        const std::string& trailer = rows.back();
        INFO(trailer);
        REQUIRE(trailer.starts_with("discover|"));
        trailers.push_back(trailer);
        const auto t = columns(trailer);
        REQUIRE(t.size() == 9);
        if (t[1] == "busy") { // a loaded host: the same cursor is returned, nothing was read
            CHECK(t[2] == "device_busy");
            CHECK(t[6] == "coverage=partial");
            plugin->descriptor->shutdown(ctx.get());
            return;
        }
        REQUIRE(t[1] == "ok");
        CHECK(t[4].size() == 10); // q=8hex
        CHECK((t[6] == "coverage=complete" || t[6] == "coverage=partial"));
        CHECK(t[7].starts_with("gaps="));
        CHECK(t[8].starts_with("not_attempted="));
        std::string next;
        for (const auto& row : rows) {
            const auto c = columns(row);
            REQUIRE(std::ranges::find(sc::kRowKinds, c[0]) != sc::kRowKinds.end());
            if (c[0] == "cert") {
                ++certs;
                REQUIRE(c.size() == 12);
                CHECK(c[1].size() == 64);
            } else if (c[0] == "coverage") {
                ++coverage;
                REQUIRE(c.size() == 6);
                CHECK(std::ranges::find(cd::kCoverageStates, std::string_view(c[3])) != cd::kCoverageStates.end());
                CHECK(cd::known_reason(c[4] == "-" ? std::string_view{} : std::string_view(c[4])));
                CHECK(c[5].starts_with("objects="));
            } else if (c[0] == "cursor") {
                next = c[1];
            }
        }
        cursor = next;
        if (cursor.empty())
            break;
    }
    CHECK(coverage >= 1);
    CHECK(std::ranges::all_of(trailers, [](const std::string& t) { return columns(t)[1] == "ok"; }));
    const bool finished = cursor.empty();
#if defined(__APPLE__)
    CHECK(certs > 40); // SystemRootCertificates.keychain alone holds well over that
#elif defined(__linux__)
    // a minimal CI image may hold no trust roots at all: every root is still answered by a coverage row
    if (finished)
        CHECK(coverage >= 17);
#endif
    (void)finished;
    plugin->descriptor->shutdown(ctx.get());
}

TEST_CASE("certificates plugin: the daemon never runs login_keychain itself, and another OS answers unsupported",
          "[certificates_login_keychain][dispatcher]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    yuzu::agent::StandalonePluginContext ctx("certificates", {});
    REQUIRE(plugin->descriptor->init(ctx.get()) == 0);
    const auto r = run(*plugin, "login_keychain");
    const auto rows = captured_rows(r.captured);
#if defined(__APPLE__)
    // declared for this OS: the daemon's one caller of execute() hands it to the session bridge, and there is none here
    CHECK(r.rc == 1);
    CHECK(rows == std::vector<std::string>{"status|not_reachable"});
#else
    CHECK(r.rc == 0);
    REQUIRE_FALSE(rows.empty());
    INFO(rows.back());
    const auto t = columns(rows.back());
    REQUIRE(t[0] == "discover");
    if (t[1] != "busy") { // a loaded host answers busy and reads nothing
        CHECK(t[1] == "ok");
        std::size_t login = 0;
        for (const std::string& row : rows) {
            const auto c = columns(row);
            if (c[0] != "coverage")
                continue;
            ++login;
            CHECK(c[1] == "mac:login");
            CHECK(c[3] == "unsupported");
            CHECK(c[4].starts_with("not_supported_here"));
        }
        CHECK(login == 1);
    }
#endif
    plugin->descriptor->shutdown(ctx.get());
}

TEST_CASE("certificates plugin: a filter that matches nothing returns coverage and a trailer, and no object rows",
          "[certificates_discover][dispatcher]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    yuzu::agent::StandalonePluginContext ctx("certificates", {});
    REQUIRE(plugin->descriptor->init(ctx.get()) == 0);
    // at most two slices (see the case above): the first and one resumed by its cursor
    constexpr int kMaxSlices = 2;
    std::string cursor;
    std::size_t coverage_rows = 0;
    for (int i = 0; i < kMaxSlices; ++i) {
        std::vector<std::pair<std::string, std::string>> params = {{"where", "x509.subject_name eq CN=no-such-certificate-yuzu-test"}};
        if (!cursor.empty())
            params.emplace_back("cursor", cursor);
        const auto r = run(*plugin, "discover", params);
        CHECK(r.rc == 0);
        const auto rows = captured_rows(r.captured);
        REQUIRE_FALSE(rows.empty());
        if (columns(rows.back())[1] == "busy") {
            plugin->descriptor->shutdown(ctx.get());
            return;
        }
        CHECK(std::ranges::none_of(rows, [](const std::string& s) { return s.starts_with("cert|") || s.starts_with("occ|"); }));
        coverage_rows += static_cast<std::size_t>(
            std::ranges::count_if(rows, [](const std::string& s) { return s.starts_with("coverage|"); }));
        cursor.clear();
        for (const auto& row : rows)
            if (row.starts_with("cursor|"))
                cursor = row.substr(7);
        if (cursor.empty())
            break;
    }
    CHECK(coverage_rows >= 1); // every source the slices entered is named, whether or not it held a match
    plugin->descriptor->shutdown(ctx.get());
}

#if defined(__APPLE__)
TEST_CASE("certificates plugin: macOS discover reports the login keychains and the user trust domain as needing a user "
          "session",
          "[certificates_discover][dispatcher][certificates_login_keychain]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    yuzu::agent::StandalonePluginContext ctx("certificates", {});
    REQUIRE(plugin->descriptor->init(ctx.get()) == 0);
    // the user and trust kinds under a filter nothing matches: coverage rows, and no certificate
    constexpr int kMaxSlices = 2;
    std::string cursor;
    std::vector<std::string> seen;
    for (int i = 0; i < kMaxSlices; ++i) {
        std::vector<std::pair<std::string, std::string>> params = {
            {"source_kinds", "user,trust"}, {"where", "x509.subject_name eq CN=no-such-certificate-yuzu-test"}};
        if (!cursor.empty())
            params.emplace_back("cursor", cursor);
        const auto r = run(*plugin, "discover", params);
        CHECK(r.rc == 0);
        const auto rows = captured_rows(r.captured);
        REQUIRE_FALSE(rows.empty());
        INFO(rows.back());
        if (columns(rows.back())[1] == "busy") { // a loaded host answers busy and reads nothing
            plugin->descriptor->shutdown(ctx.get());
            return;
        }
        seen.insert(seen.end(), rows.begin(), rows.end());
        cursor.clear();
        for (const auto& row : rows)
            if (row.starts_with("cursor|"))
                cursor = row.substr(7);
        if (cursor.empty())
            break;
    }
    for (const char* row : {"coverage|mac:login|user|not_attempted|needs_user_session|objects=0",
                            "coverage|mac:other-users-login-keychains|user|not_attempted|needs_user_session|objects=0",
                            "coverage|mac:trust:user|trust|not_attempted|needs_user_session|objects=0"})
        CHECK(std::ranges::count(seen, std::string(row)) == 1);
    plugin->descriptor->shutdown(ctx.get());
}
#endif

TEST_CASE("certificates plugin: discover names this OS's machine SSH directory in one coverage row, and the kind names are checked",
          "[certificates_discover][dispatcher][ssh]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    yuzu::agent::StandalonePluginContext ctx("certificates", {});
    REQUIRE(plugin->descriptor->init(ctx.get()) == 0);
    // a request the filters cannot match writes coverage rows only, and shape assertions are all this makes about the host
    constexpr int kMaxSlices = 2;
    std::string cursor;
    std::size_t ssh_rows = 0;
    bool finished = false;
    for (int i = 0; i < kMaxSlices; ++i) {
        std::vector<std::pair<std::string, std::string>> params = {{"where", "ssh.principal eq no-such-principal-yuzu-test"}};
        if (!cursor.empty())
            params.emplace_back("cursor", cursor);
        const auto r = run(*plugin, "discover", params);
        CHECK(r.rc == 0);
        const auto rows = captured_rows(r.captured);
        REQUIRE_FALSE(rows.empty());
        if (columns(rows.back())[1] == "busy") {
            plugin->descriptor->shutdown(ctx.get());
            return;
        }
        cursor.clear();
        for (const auto& row : rows) {
            const auto c = columns(row);
            if (c[0] == "cursor")
                cursor = c[1];
            if (c[0] == "coverage" && (c[1].starts_with("linux:ssh:") || c[1].starts_with("mac:ssh:") || c[1].starts_with("win:ssh"))) {
                ++ssh_rows;
                CHECK(c[2] == "machine");
                CHECK(std::ranges::find(cd::kCoverageStates, std::string_view(c[3])) != cd::kCoverageStates.end());
                CHECK(cd::known_reason(c[4] == "-" ? std::string_view{} : std::string_view(c[4])));
            }
        }
        if (cursor.empty()) {
            finished = true;
            break;
        }
    }
    if (finished)
        CHECK(ssh_rows == 1); // one source, one row, whatever the host holds
    // the kind names the table accepts, and one it does not
    for (const char* kind : {"ssh_key", "ssh_cert", "openpgp", "x509"}) {
        const auto r = run(*plugin, "discover", {{"kind", kind}, {"where", "occ.source_id eq no-such-source-yuzu-test"}});
        const auto rows = captured_rows(r.captured);
        REQUIRE_FALSE(rows.empty());
        CHECK_FALSE(rows.back().starts_with("discover|invalid|"));
    }
    const auto bad = run(*plugin, "discover", {{"kind", "pgp"}});
    CHECK(bad.rc == 1);
    const auto bad_rows = captured_rows(bad.captured);
    REQUIRE(bad_rows.size() == 1); // the trailer alone: nothing was read
    CHECK(bad_rows[0].starts_with("discover|invalid|bad_value|seq=0|q="));
    plugin->descriptor->shutdown(ctx.get());
}

// ---- `scan`, on the same loaded plugin ----
//
// The two plugin-level cases of the scan action live here, with the loader helpers. The real per-OS plan is NOT run
// by a unit test (it would walk /etc, /opt and the users' profile directories of whatever host builds this): what a
// real host answers is proved by the real-host round, and every rule of the plan is proved over an injected tree in
// test_certificates_scan.cpp.

TEST_CASE("certificates plugin: scan is declared on all three legs and its text states the bounds the code holds",
          "[certificates_scan][plugin]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const auto* d = plugin->descriptor;
    std::vector<std::string> actions;
    for (const char* const* a = d->actions; *a != nullptr; ++a)
        actions.emplace_back(*a);
    CHECK(actions == std::vector<std::string>{"discover", "login_keychain", "protocols", "scan", "walk", "delete"});
    const YuzuActionDescriptor* found = nullptr;
    for (std::size_t i = 0; i < d->action_descriptor_count; ++i)
        if (std::string_view{d->action_descriptors[i].action} == "scan")
            found = &d->action_descriptors[i];
    REQUIRE(found != nullptr);
    CHECK(found->linux_leg.support == YUZU_SUPPORT_SUPPORTED);
    CHECK(found->macos_leg.support == YUZU_SUPPORT_CONSTRAINED);
    CHECK(found->windows_leg.support == YUZU_SUPPORT_CONSTRAINED);
    for (const auto* leg : {&found->linux_leg, &found->macos_leg, &found->windows_leg}) {
        CHECK(leg->rung == 1);
        REQUIRE(leg->mechanism != nullptr);
        REQUIRE(leg->fallback != nullptr);
    }
    // each bound the text states is the constant the agent enforces
    const std::string note = found->linux_leg.fallback;
    CHECK(note.find(std::to_string(cd::kFileWindowBytes / (1024 * 1024)) + " MiB") != std::string::npos);
    CHECK(note.find(std::to_string(cd::kSniffBytes / 1024) + " KiB") != std::string::npos);
    for (const char* format : {"NSS cert8", "BCFKS", "IBM KDB", "BouncyCastle UBER", "Windows SST"})
        CHECK(note.find(format) != std::string::npos);
    for (const auto* leg : {&found->macos_leg, &found->windows_leg})
        CHECK(std::string_view(leg->fallback).find("user_dir_unmeasured") != std::string_view::npos);
    // the SSH and OpenPGP names, extensions and the key directories' rule are in the text of the Linux leg
    for (const char* phrase : {"authorized_keys", ".pub", ".gpg", ".kbx", ".ssh and .gnupg", "owns the file with one link"})
        CHECK(note.find(phrase) != std::string::npos);
    // every leg runs the shared SSH and OpenPGP candidate rules and decoders and says so; none opens a file in a key
    // directory by the general rule
    for (const auto* leg : {&found->linux_leg, &found->macos_leg, &found->windows_leg}) {
        CHECK(std::string_view(leg->mechanism).find("OpenPGP") != std::string_view::npos);
        CHECK(std::string_view(leg->mechanism).find("decoders") != std::string_view::npos);
        CHECK(std::string_view(leg->fallback).find("directory") != std::string_view::npos);
        CHECK(std::string_view(leg->fallback).find(".gnupg") != std::string_view::npos);
    }
    CHECK(note.find("changeit") == std::string::npos); // the default password's text is one constant, nowhere else
    CHECK(note.find("keystore_secret_ref") != std::string::npos); // the one reference parameter, named in the order of tries
}

TEST_CASE("certificates plugin: an invalid scan request or a forged cursor is refused with exit code 1 and no read",
          "[certificates_scan][plugin]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    yuzu::agent::StandalonePluginContext ctx("certificates", {});
    REQUIRE(plugin->descriptor->init(ctx.get()) == 0);
    const auto refuse = [&](std::string_view action, std::vector<std::pair<std::string, std::string>> params,
                            std::string_view reason) {
        const auto r = run(*plugin, action, std::move(params));
        CHECK(r.rc == 1);
        const auto rows = captured_rows(r.captured);
        REQUIRE(rows.size() == 1); // the trailer alone: nothing was read
        INFO(rows[0]);
        CHECK(rows[0].starts_with("discover|invalid|" + std::string(reason) + "|seq=0|q="));
    };
    // each action refuses the other's source kinds, so neither silently reads nothing
    refuse("scan", {{"source_kinds", "trust"}}, "bad_source_kinds");
    refuse("scan", {{"source_kinds", "machine,file"}}, "bad_source_kinds");
    refuse("discover", {{"source_kinds", "file"}}, "bad_source_kinds");
    // `disk` is the walk's own kind: neither of the other two reads it
    refuse("discover", {{"source_kinds", "disk"}}, "bad_source_kinds");
    refuse("scan", {{"source_kinds", "disk"}}, "bad_source_kinds");
    refuse("scan", {{"where", "container.formt eq jks"}}, "unknown_key"); // a typo is never an empty answer
    refuse("scan", {{"where", "ks.opened_with near x"}}, "unknown_operator");
    refuse("scan", {{"expires_within_days", "30"}}, "as_of_required");
    refuse("scan", {{"cursor", "cd1.AAAA.00000000000000000000000000000000"}}, "bad_cursor");
    // a named reference with nothing delivered reads nothing: no scope is installed here, so the one secret read gets NULL
    refuse("scan", {{"keystore_secret_ref", "it_ks"}}, "secret_not_delivered");
    plugin->descriptor->shutdown(ctx.get());
}

TEST_CASE("certificates plugin: discover, scan and walk answer busy|action_in_progress while their family slot is held, reading nothing",
          "[certificates_discover][certificates_scan][certificates_walk][plugin]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const yuzu::test::TempDir dir{"yuzu_test_cert_slot_"};
    std::error_code ec;
    fs::create_directories(dir.path, ec);
    auto kv = yuzu::agent::KvStore::open(dir.path / "kv_store.db");
    REQUIRE(kv.has_value());
    yuzu::agent::StandalonePluginContext ctx("certificates", {}, &*kv);
    REQUIRE(plugin->descriptor->init(ctx.get()) == 0);
    // the busy answers reach the real host storage: one counter per answer kind, bound and zeroed by init
    const auto busy_count = [&] { return kv->get("certificates", "heartbeat.busy_slot"); };
    CHECK_FALSE(busy_count().has_value());
    int busy = 0;
    const std::string forged = "cd1.AAAA.00000000000000000000000000000000";
    for (const auto& [action, family] :
         {std::pair<std::string_view, yuzu::agent::ActionSlotId>{"discover", yuzu::agent::ActionSlotId::certificates_discover},
          {"scan", yuzu::agent::ActionSlotId::certificates_scan},
          {"walk", yuzu::agent::ActionSlotId::certificates_walk}}) {
        const yuzu::agent::ActionSlotHold held = yuzu::agent::try_hold_action_slot(family);
        REQUIRE(held);
        // the slot answers once the request and its cursor are judged: the trailer alone, no plan built, no read, no cursor
        const auto r = run(*plugin, action, {});
        CHECK(r.rc == 0);
        const auto rows = captured_rows(r.captured);
        REQUIRE(rows.size() == 1);
        INFO(rows[0]);
        CHECK(rows[0].starts_with("discover|busy|action_in_progress|seq=0|q="));
        CHECK(rows[0].contains("|coverage=partial|"));
        CHECK(busy_count() == std::optional<std::string>{std::to_string(++busy)});
        // a forged cursor is refused first, as without a held slot
        const auto bad = run(*plugin, action, {{"cursor", forged}});
        CHECK(bad.rc == 1);
        const auto bad_rows = captured_rows(bad.captured);
        REQUIRE(bad_rows.size() == 1);
        CHECK(bad_rows[0].starts_with("discover|invalid|bad_cursor|"));
        // a request the action refuses at parse is answered `invalid`, not `busy`: the slot answers last
        const auto typo = run(*plugin, action, {{"source_kinds", "dsik"}});
        CHECK(typo.rc == 1);
        const auto typo_rows = captured_rows(typo.captured);
        REQUIRE(typo_rows.size() == 1);
        CHECK(typo_rows[0].starts_with("discover|invalid|bad_source_kinds|"));
        CHECK(busy_count() == std::optional<std::string>{std::to_string(busy)}); // refused requests are not busy answers
    }
    plugin->descriptor->shutdown(ctx.get());
}

TEST_CASE("certificates plugin: delete is declared constrained on all three legs and says what it does not act on",
          "[certificates_delete][plugin][descriptors]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const auto* d = plugin->descriptor;
    const YuzuActionDescriptor* found = nullptr;
    for (std::size_t i = 0; i < d->action_descriptor_count; ++i)
        if (std::string_view{d->action_descriptors[i].action} == "delete")
            found = &d->action_descriptors[i];
    REQUIRE(found != nullptr);
    CHECK(found->linux_leg.rung == 1);
    CHECK(found->macos_leg.rung == 2); // the one delete argv through the bounded runner
    CHECK(found->windows_leg.rung == 1);
    for (const auto* leg : {&found->linux_leg, &found->macos_leg, &found->windows_leg}) {
        CHECK(leg->support == YUZU_SUPPORT_CONSTRAINED);
        REQUIRE(leg->mechanism != nullptr);
        REQUIRE(leg->fallback != nullptr);
        CHECK(std::string_view(leg->mechanism).find("read again in this call") != std::string_view::npos);
    }
}

TEST_CASE("certificates plugin: delete answers busy|action_in_progress while the discover family slot is held, reading nothing",
          "[certificates_delete][plugin]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const yuzu::test::TempDir dir{"yuzu_test_cert_delete_slot_"};
    std::error_code ec;
    fs::create_directories(dir.path, ec);
    auto kv = yuzu::agent::KvStore::open(dir.path / "kv_store.db");
    REQUIRE(kv.has_value());
    yuzu::agent::StandalonePluginContext ctx("certificates", {}, &*kv);
    REQUIRE(plugin->descriptor->init(ctx.get()) == 0);
    const std::string occurrence = "0123456789abcdef0123456789abcdef";
    {
        const yuzu::agent::ActionSlotHold held = yuzu::agent::try_hold_action_slot(yuzu::agent::ActionSlotId::certificates_discover);
        REQUIRE(held);
        // the slot answers first, ahead of the load check and of any place read: the one trailer, naming the occurrence asked
        const auto r = run(*plugin, "delete", {{"occurrence", occurrence}});
        CHECK(r.rc == 1);
        const auto rows = captured_rows(r.captured);
        REQUIRE(rows.size() == 1);
        CHECK(rows[0] == "delete|busy|action_in_progress|seq=0|q=01234567|as_of=-|coverage=partial|gaps=0|not_attempted=0");
        CHECK(kv->get("certificates", "heartbeat.busy_slot") == std::optional<std::string>{"1"});
    }
    plugin->descriptor->shutdown(ctx.get());
}

TEST_CASE("certificates plugin: delete with no occurrence is refused as invalid, reading nothing", "[certificates_delete][plugin]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    yuzu::agent::StandalonePluginContext ctx("certificates", {});
    REQUIRE(plugin->descriptor->init(ctx.get()) == 0);
    const auto r = run(*plugin, "delete");
    CHECK(r.rc == 1);
    const auto rows = captured_rows(r.captured);
    REQUIRE(rows.size() == 1); // the trailer alone
    INFO(rows[0]);
    // a host under load answers busy first, ahead of the request: a valid answer that ends the case
    if (!rows[0].starts_with("delete|busy|device_busy|"))
        CHECK(rows[0].starts_with("delete|invalid|bad_occurrence|seq=0|q=00000000|"));
    plugin->descriptor->shutdown(ctx.get());
}

TEST_CASE("certificates plugin: delete of an occurrence no source of the build host holds is refused, with nothing acted on",
          "[certificates_delete][plugin]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    yuzu::agent::StandalonePluginContext ctx("certificates", {});
    REQUIRE(plugin->descriptor->init(ctx.get()) == 0);
    const auto r = run(*plugin, "delete", {{"occurrence", std::string(32, '0')}}); // no certificate has this occurrence id
    CHECK(r.rc == 1);
    const auto rows = captured_rows(r.captured);
    REQUIRE(rows.size() == 1); // the trailer alone: a miss never reaches an act
    INFO(rows[0]);
    if (!rows[0].starts_with("delete|busy|device_busy|")) { // a host under load answers busy first: valid, and ends the case
        const auto t = columns(rows[0]);
        REQUIRE(t.size() == 9);
        CHECK(t[0] == "delete");
        CHECK(t[1] == "refused");
        // the two reasons the contract leaves for a miss: the places were read whole, or a place could not be
        CHECK((t[2] == "no_deletable_occurrence" || t[2] == "lookup_incomplete"));
        CHECK(t[4] == "q=00000000");
    }
    plugin->descriptor->shutdown(ctx.get());
}

TEST_CASE("certificates plugin: scan reads the secret its parameter names, once, by that key, for this plugin only",
          "[certificates_scan][plugin][secret_ref]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    yuzu::agent::StandalonePluginContext ctx("certificates", {});
    REQUIRE(plugin->descriptor->init(ctx.get()) == 0);
    const std::string forged = "cd1.AAAA.00000000000000000000000000000000";
    const auto first_row = [&](std::string_view action, std::vector<std::pair<std::string, std::string>> params) {
        const auto r = run(*plugin, action, std::move(params));
        CHECK(r.rc == 1);
        const auto rows = captured_rows(r.captured);
        REQUIRE(rows.size() == 1);
        return rows[0];
    };
    yuzu::agent::CommandSecrets bag;
    std::string delivered = "value-the-test-delivers"; // CommandSecrets::add takes ownership of the text, wiping this copy
    bag.add("it_ks", delivered);
    {
        yuzu::agent::ScopedCommandSecrets scope("certificates", bag);
        // the positive control: with the secret delivered the request passes the secret check and reaches the cursor
        // check, which refuses the forged cursor: the one call site read the value by the key the parameter named
        CHECK(first_row("scan", {{"keystore_secret_ref", "it_ks"}, {"cursor", forged}}).starts_with("discover|invalid|bad_cursor|"));
        // another key than the one delivered, and no reference at all, are not the same answer
        CHECK(first_row("scan", {{"keystore_secret_ref", "it_other"}}).starts_with("discover|invalid|secret_not_delivered|"));
        CHECK(first_row("scan", {{"cursor", forged}}).starts_with("discover|invalid|bad_cursor|"));
        // `discover` has no such parameter: it reads no secret, so the reference changes nothing for it
        CHECK(first_row("discover", {{"keystore_secret_ref", "it_other"}, {"cursor", forged}}).starts_with("discover|invalid|bad_cursor|"));
    }
    {
        // a secret delivered to another plugin is not this plugin's
        yuzu::agent::ScopedCommandSecrets other_plugin("example", bag);
        CHECK(first_row("scan", {{"keystore_secret_ref", "it_ks"}}).starts_with("discover|invalid|secret_not_delivered|"));
    }
    plugin->descriptor->shutdown(ctx.get());
}

// ---- `walk`, on the same loaded plugin ----
//
// As for `scan`, the real walk plan is never run by a unit test: it would walk the disks of whatever host builds this.
// What a real host answers is proved by the real-host round, the stages and every rule of the plan over an injected
// tree in test_certificates_walk.cpp. Here: the declaration, and the refusals that precede any plan.

TEST_CASE("certificates plugin: walk is declared constrained on all three legs and its text says what is not walked",
          "[certificates_walk][plugin]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const auto* d = plugin->descriptor;
    std::vector<std::string> actions;
    for (const char* const* a = d->actions; *a != nullptr; ++a)
        actions.emplace_back(*a);
    CHECK(actions == std::vector<std::string>{"discover", "login_keychain", "protocols", "scan", "walk", "delete"});
    const YuzuActionDescriptor* found = nullptr;
    for (std::size_t i = 0; i < d->action_descriptor_count; ++i)
        if (std::string_view{d->action_descriptors[i].action} == "walk")
            found = &d->action_descriptors[i];
    REQUIRE(found != nullptr);
    CHECK(found->linux_leg.rung == 1);
    CHECK(found->macos_leg.rung == 1);
    CHECK(found->windows_leg.rung == 1);
    for (const auto* leg : {&found->linux_leg, &found->macos_leg, &found->windows_leg}) {
        CHECK(leg->support == YUZU_SUPPORT_CONSTRAINED);
        REQUIRE(leg->mechanism != nullptr);
        REQUIRE(leg->fallback != nullptr);
        CHECK(std::string_view(leg->fallback).find("not_attempted") != std::string_view::npos);
    }
    for (const auto* leg : {&found->macos_leg, &found->windows_leg})
        CHECK(std::string_view(leg->fallback).find("user_dir_unmeasured") != std::string_view::npos);
}

TEST_CASE("certificates plugin: an invalid walk request or a forged cursor is refused with exit code 1 and no plan built",
          "[certificates_walk][plugin]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    yuzu::agent::StandalonePluginContext ctx("certificates", {});
    REQUIRE(plugin->descriptor->init(ctx.get()) == 0);
    const auto refuse = [&](std::vector<std::pair<std::string, std::string>> params, std::string_view reason) {
        const auto r = run(*plugin, "walk", std::move(params));
        CHECK(r.rc == 1);
        const auto rows = captured_rows(r.captured);
        REQUIRE(rows.size() == 1); // the trailer alone: nothing was read
        INFO(rows[0]);
        CHECK(rows[0].starts_with("discover|invalid|" + std::string(reason) + "|seq=0|q="));
    };
    refuse({{"source_kinds", "dsik"}}, "bad_source_kinds"); // a typo is never an empty answer
    refuse({{"source_kinds", "machine,everything"}}, "bad_source_kinds");
    refuse({{"as_of", "yesterday"}}, "bad_as_of");
    refuse({{"where", "container.formt eq jks"}}, "unknown_key");
    refuse({{"expires_within_days", "30"}}, "as_of_required");
    refuse({{"cursor", "cd1.AAAA.00000000000000000000000000000000"}}, "bad_cursor"); // a forged token
    refuse({{"cursor", "not a token"}}, "bad_cursor");
    plugin->descriptor->shutdown(ctx.get());
}
