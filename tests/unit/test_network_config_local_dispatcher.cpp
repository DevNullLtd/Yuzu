/**
 * test_network_config_local_dispatcher.cpp -- PKG-NC (Wave-4 PR4.1): loads
 * the ACTUAL built network_config plugin (network_config.dylib/.so, the
 * same artifact the agent daemon loads in production) via PluginHandle::load
 * and drives it through yuzu::agent::LocalDispatcher -- the same pattern
 * test_users_posix_actions.cpp established. This exercises the real
 * rtnetlink/getifaddrs/PF_ROUTE/proc-net-arp legs end to end against the
 * actual kernel on the test host.
 *
 * What these tests can and cannot catch: do_adapters() and do_arp() both
 * return 0 on EVERY path, including getifaddrs failure and an incomplete
 * rtnetlink dump, so `rc == 0` is close to vacuous on its own. The load-
 * bearing assertions are therefore on emitted-row SHAPE (field count,
 * non-empty key fields, known status values), on macOS loopback presence,
 * and on arp de-duplication -- three properties that a broken or reverted
 * leg actually violates. Row COUNT is deliberately not asserted: an empty
 * ARP table and a container with no non-loopback interface are both
 * legitimate host states, not migration failures.
 *
 * The declaration case at the top loads the real library on every OS,
 * Windows included: the session table (`proxy` and `mapped_drives` run in the
 * signed-in user's session on Windows) is the one thing here that targets
 * Windows, and it is read from the built `.dll`, never from the source.
 * The live-read cases below it are POSIX-only (macOS + Linux): the Windows
 * legs read the host's own network state and are covered by the real-host runs.
 *
 * `adapters` and `arp` are exercised because both run real native syscalls
 * on the build host on every leg this package touches (rtnetlink/getifaddrs
 * for adapters; /proc/net/arp or the PF_ROUTE sysctl for arp) -- unlike
 * ip_addresses/dns_servers/proxy/dns_cache, which either depend on host
 * network state (a configured IP, a resolvable DNS server) or (dns_cache on
 * macOS) are an intentional permanent unsupported sentinel.
 */
#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/plugin_loader.hpp>
#include <yuzu/plugin.h>

#include "local_dispatcher.hpp"
#include "test_getenv.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace fs = std::filesystem;

namespace {

// The plugin is resolved by a path relative to the build root, so running the
// test binary from another cwd finds nothing. That is a legitimate skip for a
// developer invoking the binary by hand — but under `meson test`, which always
// sets MESON_BUILD_ROOT and runs from the right place, a missing plugin means
// the build is genuinely broken and must NOT report "All tests passed".
void require_plugin_or_skip() {
    if (yuzu::test::get_env("MESON_BUILD_ROOT") != nullptr) {
        FAIL("network_config plugin library not found under meson test — the plugin did not "
             "build, or link_depends is not forcing it to build before this test runs");
    }
    WARN("network_config plugin library not found -- skipping LocalDispatcher round-trip test "
         "(run from the build root, or via `meson test`, to exercise it)");
}

#if defined(_WIN32)
constexpr const char* kPluginExt = ".dll";
#elif defined(__APPLE__)
constexpr const char* kPluginExt = ".dylib";
#else
constexpr const char* kPluginExt = ".so";
#endif

// Mirrors test_users_posix_actions.cpp's find_users_plugin, pointed at the
// network_config plugin's own build output. Empty path (never a hard
// failure) when not found, so a build without agent plugins skips rather
// than fails.
fs::path find_network_config_plugin() {
    const std::string lib_name = std::string{"network_config"} + kPluginExt;

    std::vector<fs::path> candidates;
    if (auto* build_root = yuzu::test::get_env("MESON_BUILD_ROOT")) {
        candidates.emplace_back(fs::path{build_root} / "agents" / "plugins" / "network_config" /
                                lib_name);
    }
    // Meson launches tests with CWD=build root; agents/ sits alongside tests/.
    candidates.emplace_back(fs::path{"agents"} / "plugins" / "network_config" / lib_name);
    candidates.emplace_back(fs::path{".."} / "agents" / "plugins" / "network_config" / lib_name);
    candidates.emplace_back(fs::path{"build-macos"} / "agents" / "plugins" / "network_config" /
                            lib_name);
    candidates.emplace_back(fs::path{"build-windows"} / "agents" / "plugins" / "network_config" /
                            lib_name);
    candidates.emplace_back(fs::path{"build-linux"} / "agents" / "plugins" / "network_config" /
                            lib_name);

    for (const auto& p : candidates) {
        std::error_code ec;
        if (fs::exists(p, ec) && !ec)
            return fs::absolute(p, ec);
    }
    return {};
}

struct LoadedPlugin {
    yuzu::agent::PluginHandle handle;
    const YuzuPluginDescriptor* descriptor;
};

std::optional<LoadedPlugin> load_network_config_plugin() {
    auto plugin_path = find_network_config_plugin();
    if (plugin_path.empty())
        return std::nullopt;
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    if (!handle.has_value())
        return std::nullopt;
    const auto* descriptor = handle->descriptor();
    if (!descriptor)
        return std::nullopt;
    return LoadedPlugin{std::move(*handle), descriptor};
}


const YuzuOsLeg* leg_of(const YuzuPluginDescriptor& d, std::string_view action, std::string_view os) {
    for (std::size_t i = 0; i < d.action_descriptor_count; ++i) {
        const auto& a = d.action_descriptors[i];
        if (a.action != nullptr && action == a.action)
            return os == "linux" ? &a.linux_leg : os == "macos" ? &a.macos_leg : &a.windows_leg;
    }
    return nullptr;
}

} // namespace

// Outside the POSIX guard below, with the `.dll` lookup above, so it runs on the Windows leg too.
// A library missing under `meson test` fails through require_plugin_or_skip, it never passes.
TEST_CASE("network_config plugin: proxy and mapped_drives are Windows session actions, with a "
          "descriptor for all three OS legs",
          "[network_config][descriptors][session]") {
    auto plugin = load_network_config_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const auto& d = *plugin->descriptor;

    REQUIRE(d.abi_version >= 5);
    REQUIRE(d.session_actions != nullptr);
    REQUIRE(d.session_action_count == 2);
    std::set<std::string> session_names;
    for (std::size_t i = 0; i < d.session_action_count; ++i) {
        const auto& s = d.session_actions[i];
        REQUIRE(s.action != nullptr);
        INFO("session action: " << s.action);
        session_names.insert(s.action);
        CHECK(s.os_mask == YUZU_SESSION_OS_WINDOWS);
        CHECK(s.deadline_seconds == 30);
        CHECK(s.deferred_collector == nullptr);
    }
    CHECK(session_names == std::set<std::string>{"proxy", "mapped_drives"});

    std::set<std::string> actions;
    for (const char* const* a = d.actions; a != nullptr && *a != nullptr; ++a)
        actions.insert(*a);
    CHECK(actions.count("mapped_drives") == 1);
    CHECK(actions.count("proxy") == 1);

    const YuzuOsLeg* proxy_win = leg_of(d, "proxy", "windows");
    REQUIRE(proxy_win != nullptr);
    CHECK(proxy_win->support == YUZU_SUPPORT_SUPPORTED);
    CHECK(proxy_win->rung == 1);
    CHECK(std::string_view{proxy_win->mechanism} == "user_session_bridge+winhttp_ie_proxy_config");
    REQUIRE(proxy_win->fallback != nullptr);
    CHECK(std::string_view{proxy_win->fallback}.find("not_reachable") != std::string_view::npos);

    const YuzuOsLeg* drives_win = leg_of(d, "mapped_drives", "windows");
    REQUIRE(drives_win != nullptr);
    CHECK(drives_win->support == YUZU_SUPPORT_SUPPORTED);
    CHECK(drives_win->rung == 1);
    CHECK(std::string_view{drives_win->mechanism} == "user_session_bridge+wnet_enum");
    REQUIRE(drives_win->fallback != nullptr);
    CHECK(std::string_view{drives_win->fallback}.find("not_reachable") != std::string_view::npos);

    for (const char* os : {"linux", "macos"}) {
        INFO("os: " << os);
        const YuzuOsLeg* leg = leg_of(d, "mapped_drives", os);
        REQUIRE(leg != nullptr);
        CHECK(leg->support == YUZU_SUPPORT_UNSUPPORTED);
        // proxy is declared on these OSes too (untouched: it is not UNDECLARED).
        const YuzuOsLeg* proxy = leg_of(d, "proxy", os);
        REQUIRE(proxy != nullptr);
        CHECK(proxy->support != YUZU_SUPPORT_UNDECLARED);
    }
}

#ifndef _WIN32

namespace {

// Captured plugin output is newline-separated `field|field|...` rows. These
// two helpers let the tests assert on SHAPE rather than only on rc, which
// do_adapters()/do_arp() return as 0 on every path including failure.
std::vector<std::string> rows_with_prefix(const std::string& captured, const std::string& prefix) {
    std::vector<std::string> out;
    std::istringstream ss(captured);
    std::string line;
    while (std::getline(ss, line)) {
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        if (line.rfind(prefix, 0) == 0)
            out.push_back(line);
    }
    return out;
}

std::vector<std::string> split_fields(const std::string& row) {
    std::vector<std::string> out;
    std::string cur;
    std::istringstream ss(row);
    while (std::getline(ss, cur, '|'))
        out.push_back(cur);
    return out;
}

#if defined(__linux__)
// do_adapters() unconditionally filters `lo` on Linux (network_config_plugin.cpp),
// so a loopback-only network namespace (`unshare -n`, `docker run --network=none`,
// or any other network-isolated sandbox) legitimately yields zero `adapter|` rows
// -- that is not a migration failure. Reads /proc/net/dev's interface column
// (skipping the two header lines) rather than trusting the environment to have
// a non-loopback link, so the row-count assertion below can tell "empty because
// isolated" apart from "empty because the leg broke".
bool linux_has_non_loopback_interface() {
    std::ifstream in("/proc/net/dev");
    if (!in)
        return true; // can't tell -- don't suppress the assertion on a read failure
    std::string line;
    int lineno = 0;
    while (std::getline(in, line)) {
        if (++lineno <= 2)
            continue; // two fixed header lines
        auto colon = line.find(':');
        if (colon == std::string::npos)
            continue;
        std::string name = line.substr(0, colon);
        // Trim leading whitespace the column is padded with.
        auto start = name.find_first_not_of(" \t");
        if (start == std::string::npos)
            continue;
        name = name.substr(start);
        if (name != "lo")
            return true;
    }
    return false;
}
#endif

} // namespace

TEST_CASE("network_config plugin: mapped_drives answers the unsupported row on this OS",
          "[network_config][posix_actions]") {
    auto plugin = load_network_config_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    yuzu::agent::LocalDispatcher dispatcher;
    auto result = dispatcher.run(plugin->descriptor, "mapped_drives");
    CHECK(result.rc == 0);
    const auto rows = rows_with_prefix(result.captured, "drive|");
    REQUIRE(rows.size() == 1);
    const auto f = split_fields(rows[0]);
    REQUIRE(f.size() == 3);
    CHECK(f[1] == "unsupported");
    CHECK_FALSE(f[2].empty());
}

TEST_CASE("network_config plugin: adapters lists at least one real interface via the native leg",
         "[network_config][posix_actions]") {
    auto plugin = load_network_config_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }

    yuzu::agent::LocalDispatcher dispatcher;
    auto result = dispatcher.run(plugin->descriptor, "adapters");
    CHECK(result.rc == 0);

    // rc alone proves nothing: do_adapters() returns 0 on every path,
    // including getifaddrs failure and an incomplete rtnetlink dump. Assert
    // on the OUTPUT so a broken or reverted leg actually turns this red.
    const auto rows = rows_with_prefix(result.captured, "adapter|");

    // macOS reports lo0 unconditionally (do_adapters() never filters it there),
    // so a real macOS host always yields at least one row — an empty result
    // means the leg failed. On Linux, do_adapters() unconditionally filters
    // `lo`, so a host in a loopback-only network namespace (`unshare -n`,
    // `docker run --network=none`, or any other network-isolated sandbox)
    // legitimately has ZERO non-loopback interfaces and correctly emits zero
    // rows — that is a legitimate host state, not a migration failure, the
    // same reasoning the `arp` test below already applies to an empty ARP
    // table. So the row-count assertion is conditioned on /proc/net/dev
    // actually exposing a non-loopback interface; the row-SHAPE assertions
    // below stay unconditional either way.
    //
    // This assertion was originally written inside the __APPLE__ block below,
    // which made the whole case degenerate to `CHECK(rc == 0)` plus a loop
    // over an empty vector on Linux — one assertion, and green against a
    // completely broken rtnetlink leg, since do_adapters() returns 0 on
    // getifaddrs failure and on an incomplete dump alike. Linux is the only
    // platform where the new rtnetlink code actually executes, so gating the
    // one load-bearing guard behind macOS inverted the test's purpose. It
    // must still fail on Linux when a non-loopback interface exists but the
    // leg reports nothing.
#if defined(__linux__)
    if (linux_has_non_loopback_interface())
        REQUIRE_FALSE(rows.empty());
#else
    REQUIRE_FALSE(rows.empty());
#endif

#if defined(__APPLE__)
    // macOS always has lo0, and the pre-migration `ifconfig -a` leg reported
    // it as a real adapter row. An early migration draft copied a loopback
    // skip here from do_ip_addresses and silently dropped it -- caught only
    // by a live before/after parity diff. This pins that regression.
    bool saw_lo0 = false;
    for (const auto& r : rows) {
        if (r.rfind("adapter|lo0|", 0) == 0)
            saw_lo0 = true;
    }
    CHECK(saw_lo0); // do_adapters must NOT filter loopback on macOS

    // A bridge's own interface type is IFT_BRIDGE; its link-layer address type reads as
    // Ethernet. Where the host has a bridge<N>, the kind comes from the interface type.
    for (const auto& r : rows) {
        const auto f = split_fields(r);
        if (f.size() == 6 && f[1].rfind("bridge", 0) == 0)
            CHECK(f[5] == "virtual");
    }
#endif

    // Shape contract, portable: every row is `adapter|name|mac|speed|status|kind`
    // with a non-empty name, a status drawn from the known set and a kind from the
    // closed vocabulary. A leg that emits a wrong field count, an unmapped status
    // or an unlisted kind fails here.
    for (const auto& r : rows) {
        const auto f = split_fields(r);
        CHECK(f.size() == 6);
        if (f.size() == 6) {
            CHECK_FALSE(f[1].empty());
            CHECK((f[4] == "up" || f[4] == "down" || f[4] == "unknown"));
            CHECK((f[5] == "ethernet" || f[5] == "loopback" || f[5] == "tunnel" ||
                   f[5] == "vpn" || f[5] == "ppp" || f[5] == "virtual" || f[5] == "other"));
        }
    }
}

TEST_CASE("network_config plugin: arp exercises the real native leg without error",
         "[network_config][posix_actions]") {
    auto plugin = load_network_config_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }

    yuzu::agent::LocalDispatcher dispatcher;
    auto result = dispatcher.run(plugin->descriptor, "arp");
    CHECK(result.rc == 0);

    // An empty ARP/neighbour table is legitimate on a freshly-booted or
    // sandboxed runner, so row COUNT is not asserted. Row SHAPE is: every
    // emitted row must be `arp|iface|ip|mac|type` with a non-empty ip and
    // mac. The macOS leg honestly reports iface and type as "-" (the
    // RTF_LLINFO dump does not carry them); it must still emit five fields.
    for (const auto& r : rows_with_prefix(result.captured, "arp|")) {
        const auto f = split_fields(r);
        CHECK(f.size() == 5);
        if (f.size() == 5) {
            CHECK_FALSE(f[2].empty()); // ip
            CHECK_FALSE(f[3].empty()); // mac
        }
    }

    // Duplicate (ip, mac) rows were a real regression on macOS: the
    // PF_ROUTE dump can report the same neighbour twice and the first draft
    // emitted both. Deduplication is part of the contract.
    const auto rows = rows_with_prefix(result.captured, "arp|");
    std::set<std::string> unique(rows.begin(), rows.end());
    CHECK(unique.size() == rows.size());
}

TEST_CASE("network_config plugin: routes exercises the real native leg and reports a typed status",
          "[network_config][posix_actions]") {
    auto plugin = load_network_config_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }

    yuzu::agent::LocalDispatcher dispatcher;
    auto result = dispatcher.run(plugin->descriptor, "routes");
    CHECK(result.rc == 0);

    // The leg ALWAYS declares a status (the plugin reports every data-level outcome through it),
    // so UNDECLARED would mean the action never reached the leg. A host with no routes at all is
    // legitimate (a `--network none` container), so row COUNT is not asserted; row SHAPE is.
    CHECK(result.result_status != YUZU_RESULT_STATUS_UNDECLARED);
    if (result.result_status == YUZU_RESULT_STATUS_OK)
        CHECK(result.result_completeness == YUZU_RESULT_COMPLETENESS_FULL);
    else
        CHECK(result.result_provenance.rfind("network_config:", 0) == 0);

    const auto rows = rows_with_prefix(result.captured, "route|");
    if (result.result_status == YUZU_RESULT_STATUS_UNAVAILABLE)
        CHECK(rows.empty()); // an unreadable table is never reported as rows

    // A leg that is broken outright (a dump that always fails, a decoder that skips everything,
    // a zero cap) yields UNAVAILABLE or zero rows and would pass every check above, so compare
    // against an independent oracle for "this host has routes". macOS: every workstation and CI
    // runner has at least a loopback route. Linux: /proc/net/route lists the IPv4 main table
    // after a one-line header; skip the oracle only when it cannot be read or is empty (a
    // `--network none` container).
#if defined(__APPLE__)
    CHECK(result.result_status == YUZU_RESULT_STATUS_OK);
    CHECK_FALSE(rows.empty());
#elif defined(__linux__)
    {
        std::ifstream in("/proc/net/route");
        std::string line;
        int lines = 0;
        while (std::getline(in, line))
            ++lines;
        if (lines > 1) { // header + at least one IPv4 route
            CHECK(result.result_status != YUZU_RESULT_STATUS_UNAVAILABLE);
            CHECK(std::any_of(rows.begin(), rows.end(),
                              [](const std::string& r) { return r.rfind("route|ipv4|", 0) == 0; }));
        }
    }
#endif
    const std::set<std::string> families{"ipv4", "ipv6"};
    const std::set<std::string> types{"unicast", "blackhole", "unreachable", "prohibit", "throw",
                                      "reject",  "nat",       "xresolve"};
    for (const auto& r : rows) {
        const auto f = split_fields(r);
        // route|family|destination|prefix_len|gateway|interface|metric|table|type|origin
        REQUIRE(f.size() == 10);
        CHECK(families.count(f[1]) == 1);
        CHECK_FALSE(f[2].empty());
        CHECK_FALSE(f[3].empty());
        CHECK(std::all_of(f[3].begin(), f[3].end(), [](unsigned char c) { return std::isdigit(c); }));
        CHECK_FALSE(f[4].empty()); // `-` when on-link, never empty
        CHECK_FALSE(f[5].empty());
        CHECK((types.count(f[8]) == 1 || f[8].rfind("type", 0) == 0));
        CHECK_FALSE(f[9].empty());
    }
}

#endif // !_WIN32
