// test_echo_schema_registry.cpp -- Pin OS compatibility metadata + capture
// method validation introduced by issue #59.
//
// These tests anchor invariants the Echo plugin relies on at runtime:
//   * every capture source declares OsSupport for windows/linux/macos so
//     the `compatibility` action can never silently report a missing OS;
//   * every supported (non-`kUnsupported`) row carries a non-empty
//     `capture_method` so operators reading the matrix always see *how*
//     the data is gathered;
//   * the `accepted_capture_methods` accept-list returned to
//     `do_configure` is the de-duplicated union of all non-Unsupported
//     methods, sorted, so error messages are stable.

#include "echo_fold_schema.hpp"
#include "echo_schema_registry.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <set>
#include <string>

using namespace yuzu::echo;

TEST_CASE("Echo schema: every source has windows/linux/macos OsSupport rows",
          "[echo][schema][issue59]") {
    const auto& sources = capture_sources();
    REQUIRE(!sources.empty());

    for (const auto& src : sources) {
        std::set<std::string> oses;
        for (const auto& s : src.os_support) {
            oses.insert(std::string{s.os});
        }
        INFO("source=" << src.name);
        CHECK(oses.contains("windows"));
        CHECK(oses.contains("linux"));
        CHECK(oses.contains("macos"));
    }
}

TEST_CASE("Echo schema: every supported OsSupport row has a capture_method and notes",
          "[echo][schema][issue59]") {
    for (const auto& src : capture_sources()) {
        for (const auto& os : src.os_support) {
            if (os.status == OsSupportStatus::kUnsupported)
                continue;  // unsupported rows can omit method/notes
            INFO("source=" << src.name << " os=" << os.os);
            CHECK_FALSE(os.capture_method.empty());
            CHECK_FALSE(os.notes.empty());
        }
    }
}

TEST_CASE("Echo schema: accepted_capture_methods returns the deduped sorted union",
          "[echo][schema][issue59]") {
    auto methods = accepted_capture_methods("tcp");

    REQUIRE_FALSE(methods.empty());

    // Sorted check
    auto copy = methods;
    std::sort(copy.begin(), copy.end());
    CHECK(copy == methods);

    // Deduped check
    std::set<std::string> unique{methods.begin(), methods.end()};
    CHECK(unique.size() == methods.size());

    // The current TCP source declares iphlpapi (Windows), procfs (Linux),
    // and proc_pidfdinfo (macOS — libproc-based, replaced the original
    // `lsof` declaration in 5a41db5 to match the actual collector
    // implementation). All three should be in the accept-list.
    CHECK(unique.contains("iphlpapi"));
    CHECK(unique.contains("procfs"));
    CHECK(unique.contains("proc_pidfdinfo"));
}

TEST_CASE("Echo schema: accepted_capture_methods is empty for an unknown source",
          "[echo][schema][issue59]") {
    auto methods = accepted_capture_methods("nope_does_not_exist");
    CHECK(methods.empty());
}

TEST_CASE("Echo schema: kPlanned methods stay in the accept-list",
          "[echo][schema][issue59]") {
    // The accept-list intentionally includes kPlanned methods so operators
    // can pre-stage configuration. Verify the contract: any method whose
    // status is kPlanned must appear in accepted_capture_methods so a
    // configure call with that value succeeds (and the plugin separately
    // emits a `warn|...` line that the implementation isn't yet wired).
    int planned_rows_checked = 0;
    for (const auto& src : capture_sources()) {
        auto accepted = accepted_capture_methods(src.name);
        for (const auto& os : src.os_support) {
            if (os.status == OsSupportStatus::kPlanned) {
                ++planned_rows_checked;
                INFO("source=" << src.name << " planned method=" << os.capture_method);
                CHECK(std::find(accepted.begin(), accepted.end(),
                                std::string{os.capture_method}) != accepted.end());
            }
        }
    }
    // #544 — guard against silent vacuity: with zero kPlanned rows the loop runs
    // no assertions and the pre-staging contract goes untested (the original bug
    // — the test "passed" while checking nothing). Require at least one so this
    // fails loudly if the kPlanned methods are ever removed.
    REQUIRE(planned_rows_checked > 0);
}

TEST_CASE("Echo schema: kUnsupported methods are excluded from the accept-list",
          "[echo][schema][issue59]") {
    // Symmetric invariant: an OsSupport row marked kUnsupported must not
    // contribute its capture_method to the accept-list (an operator
    // configuring a method we cannot deliver should be rejected at
    // configure time, not silently downgraded at collect time).
    for (const auto& src : capture_sources()) {
        auto accepted = accepted_capture_methods(src.name);
        for (const auto& os : src.os_support) {
            if (os.status != OsSupportStatus::kUnsupported)
                continue;
            if (os.capture_method.empty())
                continue;  // unsupported rows often omit method
            // Only fail if no other row provides the same method as supported.
            bool covered_elsewhere = false;
            for (const auto& other : src.os_support) {
                if (&other == &os) continue;
                if (other.status != OsSupportStatus::kUnsupported &&
                    other.capture_method == os.capture_method) {
                    covered_elsewhere = true;
                    break;
                }
            }
            if (!covered_elsewhere) {
                INFO("source=" << src.name << " unsupported-only method=" << os.capture_method);
                CHECK(std::find(accepted.begin(), accepted.end(),
                                std::string{os.capture_method}) == accepted.end());
            }
        }
    }
}

// ── #540: per-OS capture-method accept-list ────────────────────────────────

TEST_CASE("Echo schema: accepted_capture_methods_for_os is OS-specific (#540)",
          "[echo][schema][issue59]") {
    // The OS-blind union accepts every method across all platforms — which is
    // exactly the #540 bug: a Linux agent could store the Windows-only
    // 'iphlpapi'. The per-OS accessor must NOT leak another OS's methods.
    auto unioned = accepted_capture_methods("tcp");
    auto contains = [](const std::vector<std::string>& v, const std::string& s) {
        return std::find(v.begin(), v.end(), s) != v.end();
    };

    // The union (the buggy validation surface) contains all platforms' methods.
    CHECK(contains(unioned, "iphlpapi"));    // windows
    CHECK(contains(unioned, "procfs"));      // linux
    CHECK(contains(unioned, "proc_pidfdinfo")); // macos

    auto linux_ok = accepted_capture_methods_for_os("tcp", "linux");
    CHECK(contains(linux_ok, "procfs"));
    CHECK_FALSE(contains(linux_ok, "iphlpapi"));      // Windows-only — must be rejected on Linux
    CHECK_FALSE(contains(linux_ok, "proc_pidfdinfo")); // macOS-only

    auto win_ok = accepted_capture_methods_for_os("tcp", "windows");
    CHECK(contains(win_ok, "iphlpapi"));
    CHECK_FALSE(contains(win_ok, "procfs"));

    auto mac_ok = accepted_capture_methods_for_os("tcp", "macos");
    CHECK(contains(mac_ok, "proc_pidfdinfo")); // fallback/seed poll
    CHECK(contains(mac_ok, "nstat"));          // primary tcp-lifecycle source (roadmap 2.2)
    CHECK_FALSE(contains(mac_ok, "iphlpapi"));

    // An unknown OS yields an empty accept-list (everything rejected, fail-safe).
    CHECK(accepted_capture_methods_for_os("tcp", "plan9").empty());
}

TEST_CASE("Echo schema: current_platform_os is one of the supported triplet",
          "[echo][schema][issue59]") {
    auto os = current_platform_os();
    CHECK((os == "windows" || os == "linux" || os == "macos"));
    // And the running platform's tcp accept-list is non-empty (every supported
    // OS has at least a polling-equivalent capture method).
    CHECK_FALSE(accepted_capture_methods_for_os("tcp", os).empty());
}

TEST_CASE("Echo schema: effective network capture method is always polling today",
          "[echo][schema][issue1528]") {
    // `do_configure` stores any `network_capture_method` in
    // accepted_capture_methods("tcp") (plus the "polling" sentinel), but
    // collect_fast always polls via enumerate_connections() regardless.
    // effective_network_capture_method() is the single source of truth the
    // `status` action reports so it can never claim a stored-but-unwired method
    // is the active mechanism. Until a kernel-event collector lands, every
    // configured value must collapse to "polling".

    // Round-trip: the documented default maps to itself.
    CHECK(effective_network_capture_method("polling") == "polling");

    // Core invariant (issue #1528 acceptance): EVERY value `do_configure` will
    // accept for network_capture_method must report effective "polling" and must
    // NOT be reported back as the active mechanism. The tcp accept-list is the
    // exact configurable set; the kSupported platform APIs (procfs / iphlpapi /
    // proc_pidfdinfo) ARE the polling implementation, so the status field
    // reports the logical "polling" rather than the underlying API -- and a
    // cross-OS value (e.g. iphlpapi stored on a Linux box reading /proc/net) can
    // never masquerade as the active mechanism.
    auto configurable = accepted_capture_methods("tcp");
    REQUIRE_FALSE(configurable.empty());  // guard against a vacuous loop
    for (const auto& method : configurable) {
        INFO("configurable network_capture_method=" << method);
        CHECK(effective_network_capture_method(method) == "polling");
        CHECK(effective_network_capture_method(method) != method);
    }

    // Forward-looking: etw / endpoint_security are named in the issue and the
    // echo.yaml/echo.md prose as the kernel-event methods that would be pre-staged
    // once their collectors land (they are NOT in the tcp accept-list today, so
    // they appear here as explicit literals, not via the registry). The helper
    // is total -- it must collapse them to "polling" too until those collectors
    // are wired, which is when this function gains its runtime branch.
    CHECK(effective_network_capture_method("etw") == "polling");
    CHECK(effective_network_capture_method("endpoint_security") == "polling");

    // Total-function contract: empty and unknown inputs are inert (the helper
    // ignores `configured` today) and still report the truthful mechanism.
    CHECK(effective_network_capture_method("") == "polling");
    CHECK(effective_network_capture_method("not_a_real_method") == "polling");
}

TEST_CASE("Echo schema: the registry source row (PR11.8)", "[echo][schema][registry]") {
    const CaptureSourceDef* def = nullptr;
    for (const auto& src : capture_sources())
        if (src.name == "registry")
            def = &src;
    REQUIRE(def != nullptr);
    CHECK(def->dollar_name == "Registry");
    CHECK(def->default_enabled);
    REQUIRE(def->os_support.size() == 3);
    CHECK(os_support_status("registry", "windows") == OsSupportStatus::kSupported);
    CHECK(supported_capture_method("registry", "windows") == "regnotify+etw");
    CHECK(os_support_status("registry", "linux") == OsSupportStatus::kUnsupported);
    CHECK(os_support_status("registry", "macos") == OsSupportStatus::kUnsupported);
    REQUIRE(def->granularities.size() == 2); // hourly + daily roll-up tiers, no raw table
    CHECK(def->granularities[0].suffix == "hourly");
    CHECK(def->granularities[0].retention_type == RetentionType::kTimeBased);
    CHECK(def->granularities[0].retention_default == 7776000);
    CHECK(def->granularities[1].suffix == "daily");
    CHECK(is_queryable_table("registry_hourly"));
    CHECK_FALSE(is_queryable_table("registry_live")); // the retired raw name is not queryable
}

// ── Per-source default-enabled (review R1) ──────────────────────────────────

TEST_CASE("Echo schema: every capture source ships default_enabled=true",
          "[echo][schema][default-on]") {
    // default_enabled is the single source of truth the plugin's source_enabled(),
    // do_status(), apply_source_enabled_transition(), and run_retention() all
    // read. Registry-wide invariant: NO source may declare default_enabled=false
    // — a source added with that default fails here rather than shipping off.
    REQUIRE_FALSE(capture_sources().empty());
    for (const auto& src : capture_sources()) {
        INFO("source=" << src.name);
        CHECK(src.default_enabled);
        CHECK(source_default_enabled(src.name));
    }
    // An unknown source falls back to the default-on value.
    CHECK(source_default_enabled("does_not_exist"));
}

TEST_CASE("Echo schema: software source is registered with three tiers + Windows support",
          "[echo][schema][software]") {
    const auto& sources = capture_sources();
    auto it = std::find_if(sources.begin(), sources.end(),
                           [](const CaptureSourceDef& s) { return s.name == "software"; });
    REQUIRE(it != sources.end());
    CHECK(it->dollar_name == "Software");

    // hourly + daily + monthly, the roll-up tiers the fold writes (there is no raw live table).
    REQUIRE(it->granularities.size() == 3);
    CHECK(it->granularities[0].suffix == "hourly");
    CHECK(it->granularities[1].suffix == "daily");
    CHECK(it->granularities[2].suffix == "monthly");
    for (const auto& g : it->granularities)
        CHECK(g.retention_type == RetentionType::kTimeBased);

    // Windows is fully supported; Linux/macOS are planned (queryable-empty).
    for (const auto& os : it->os_support) {
        if (os.os == "windows")
            CHECK(os.status == OsSupportStatus::kSupported);
        else
            CHECK(os.status == OsSupportStatus::kPlanned);
    }
}

TEST_CASE("Echo schema: perf + procperf are supported on Windows AND Linux (procfs)",
          "[echo][schema][perf]") {
    const auto& sources = capture_sources();
    for (const auto* name : {"perf", "procperf"}) {
        auto it = std::find_if(sources.begin(), sources.end(),
                               [&](const CaptureSourceDef& s) { return s.name == name; });
        REQUIRE(it != sources.end());
        // All three OS rows must be PRESENT — without this the loop would pass
        // vacuously if a row were ever dropped from os_support.
        REQUIRE(it->os_support.size() == 3);
        bool saw_windows = false, saw_linux = false, saw_macos = false;
        for (const auto& os : it->os_support) {
            INFO("source=" << name << " os=" << os.os);
            if (os.os == "windows" || os.os == "linux") {
                (os.os == "windows" ? saw_windows : saw_linux) = true;
                CHECK(os.status == OsSupportStatus::kSupported);
                if (os.os == "linux")
                    CHECK(os.capture_method == "procfs");
            } else {
                saw_macos = (os.os == "macos");
                CHECK(os.status == OsSupportStatus::kPlanned); // macOS still planned
            }
        }
        CHECK(saw_windows);
        CHECK(saw_linux);
        CHECK(saw_macos);
    }
}

TEST_CASE("Echo schema: $Software dollar-names translate and DDL has the columns",
          "[echo][schema][software]") {
    CHECK_FALSE(translate_dollar_name("$Software_Live").has_value()); // retired raw name
    CHECK(translate_dollar_name("$Software_Daily") == "software_daily");
    CHECK(translate_dollar_name("$Software_Monthly") == "software_monthly");

    // The warehouse tables are allowlisted for the read-only echo.sql sandbox.
    CHECK_FALSE(is_queryable_table("software_live"));
    CHECK(is_queryable_table("software_daily"));

    // No DDL creates software_live: a roll-up tier is created by the fold DDL (a table behind a
    // view), and the retired raw name has neither a table nor a view.
    CHECK(generate_warehouse_ddl().find("software_live") == std::string::npos);
    CHECK(generate_fold_ddl().find("software_live") == std::string::npos);
    CHECK(generate_fold_ddl().find("CREATE TABLE IF NOT EXISTS software_hourly_r") != std::string::npos);
    CHECK(columns_for_table("software_live").empty());

    // The hourly tier carries the application identity and the event counts (machine scope only
    // — no scope/user); daily/monthly carry the same count rollup.
    auto hourly_cols = columns_for_table("software_hourly");
    for (const auto* c : {"name", "version", "publisher", "install_count", "remove_count",
                          "upgrade_count"}) {
        INFO("software_hourly column=" << c);
        CHECK(std::find(hourly_cols.begin(), hourly_cols.end(), c) != hourly_cols.end());
    }
    // scope/user were dropped with per-user scope (#1620) — they must NOT exist.
    for (const auto* c : {"scope", "user"}) {
        INFO("software_hourly must NOT have column=" << c);
        CHECK(std::find(hourly_cols.begin(), hourly_cols.end(), c) == hourly_cols.end());
    }
    auto daily_cols = columns_for_table("software_daily");
    for (const auto* c : {"install_count", "remove_count", "upgrade_count"}) {
        INFO("software_daily column=" << c);
        CHECK(std::find(daily_cols.begin(), daily_cols.end(), c) != daily_cols.end());
    }
}

TEST_CASE("Echo schema: usage tables are excluded from the echo.sql allowlist (#4260)",
          "[echo][schema][security][usage]") {
    // The three usage tables are read ONLY via the Forensics-gated app_usage
    // plugin reads, never through generic echo.sql (Infrastructure:Read).
    CHECK_FALSE(is_queryable_table("usage_live"));
    CHECK_FALSE(is_queryable_table("usage_daily"));
    CHECK_FALSE(is_queryable_table("usage_daily_user"));

    // A generic warehouse table stays reachable -- this isn't a broken allowlist.
    CHECK(is_queryable_table("process_hourly"));
    CHECK(is_queryable_table("echo_config"));
    CHECK(is_queryable_table("echo_cursor"));
}

TEST_CASE("Echo schema: netqual Windows is kSupportedConstrained via estats (ADR-3017)",
          "[echo][schema][netqual]") {
    const auto& sources = capture_sources();
    auto it = std::find_if(sources.begin(), sources.end(),
                           [](const CaptureSourceDef& s) { return s.name == "netqual"; });
    REQUIRE(it != sources.end());

    // Windows graduated kPlanned -> kSupportedConstrained (elevation-gated, ms
    // RTT, since-enable lifetimes); Linux stays fully supported; macOS graduated
    // kPlanned -> kSupportedConstrained too (roadmap 2.2, nstat — root needed for
    // system-wide flow visibility).
    for (const auto& os : it->os_support) {
        INFO("netqual os=" << os.os);
        if (os.os == "windows") {
            CHECK(os.status == OsSupportStatus::kSupportedConstrained);
            CHECK(os.capture_method == "estats");
        } else if (os.os == "linux") {
            CHECK(os.status == OsSupportStatus::kSupported);
        } else {
            CHECK(os.os == "macos");
            CHECK(os.status == OsSupportStatus::kSupportedConstrained);
            CHECK(os.capture_method == "nstat");
        }
    }
    auto win_methods = accepted_capture_methods_for_os("netqual", "windows");
    CHECK(std::find(win_methods.begin(), win_methods.end(), "estats") != win_methods.end());
    auto mac_methods = accepted_capture_methods_for_os("netqual", "macos");
    CHECK(std::find(mac_methods.begin(), mac_methods.end(), "nstat") != mac_methods.end());

    // The per-boot retrospective baseline tier (a plain table) plus the hourly and daily roll-ups.
    REQUIRE(it->granularities.size() == 3);
    CHECK(it->granularities[0].suffix == "boot");
    CHECK(it->granularities[0].retention_type == RetentionType::kRowCount);
    CHECK(it->granularities[1].suffix == "hourly");
    CHECK(it->granularities[2].suffix == "daily");

    CHECK(translate_dollar_name("$NetQual_Boot") == "netqual_boot");
    CHECK(is_queryable_table("netqual_boot"));
    auto boot_cols = columns_for_table("netqual_boot");
    for (const auto* c : {"boot_ts", "window_s", "retrans_segs", "segs_out", "if_in_errors"}) {
        INFO("netqual_boot column=" << c);
        CHECK(std::find(boot_cols.begin(), boot_cols.end(), c) != boot_cols.end());
    }
}

TEST_CASE("Echo schema: netconn source is registered with hourly and daily tiers and Windows wevtapi support",
          "[echo][schema][netconn]") {
    const auto& sources = capture_sources();
    auto it = std::find_if(sources.begin(), sources.end(),
                           [](const CaptureSourceDef& s) { return s.name == "netconn"; });
    REQUIRE(it != sources.end());
    CHECK(it->dollar_name == "NetConn");

    REQUIRE(it->granularities.size() == 2);
    CHECK(it->granularities[0].suffix == "hourly");
    CHECK(it->granularities[1].suffix == "daily");
    for (const auto& g : it->granularities)
        CHECK(g.retention_type == RetentionType::kTimeBased);

    for (const auto& os : it->os_support) {
        INFO("netconn os=" << os.os);
        if (os.os == "windows") {
            CHECK(os.status == OsSupportStatus::kSupported);
            CHECK(os.capture_method == "wevtapi");
        } else {
            CHECK(os.status == OsSupportStatus::kPlanned);
        }
    }

    CHECK_FALSE(translate_dollar_name("$NetConn_Live").has_value()); // retired raw name
    CHECK_FALSE(is_queryable_table("netconn_live"));
    CHECK(translate_dollar_name("$NetConn_Hourly") == "netconn_hourly");
    CHECK(is_queryable_table("netconn_hourly"));
    auto cols = columns_for_table("netconn_hourly");
    // The full column set IS the privacy contract: closed enum/numeric fields
    // only — any free-text addition (SSID, profile name, GUID) must fail here.
    const std::vector<std::string> expected = {
        "id",         "hour_ts",    "action",   "channel",    "category",
        "capability", "iface_kind", "reason_code", "phy_type", "auth_alg",
        "cipher_alg", "event_count", "last_ts"};
    CHECK(cols == expected);
}

// ── Wave-2 registry reconciliation: arp/mapdrive graduations ────────────────
//
// b3 (arp) and b2 (mapdrive-macOS) wired their non-Windows legs; this
// registry-reconciliation package flipped the three rows below from
// kPlanned to their real status. These pin the flips directly (independent
// of the dynamic TSV cross-check in test_echo_capability_table.cpp) so a
// future edit that regresses either side back toward "planned" is caught
// here even if the TSV mirror were edited in lockstep.

TEST_CASE("Echo schema: arp graduated to supported on Linux (procfs)",
          "[echo][schema][arp]") {
    const auto& sources = capture_sources();
    auto it = std::find_if(sources.begin(), sources.end(),
                           [](const CaptureSourceDef& s) { return s.name == "arp"; });
    REQUIRE(it != sources.end());
    auto os_it = std::find_if(it->os_support.begin(), it->os_support.end(),
                              [](const auto& os) { return os.os == "linux"; });
    REQUIRE(os_it != it->os_support.end());
    CHECK(os_it->status == OsSupportStatus::kSupported);
    CHECK(os_it->capture_method == "procfs");
}

TEST_CASE("Echo schema: arp graduated to constrained on macOS (route_sysctl, "
         "entry_type always unknown)",
          "[echo][schema][arp]") {
    const auto& sources = capture_sources();
    auto it = std::find_if(sources.begin(), sources.end(),
                           [](const CaptureSourceDef& s) { return s.name == "arp"; });
    REQUIRE(it != sources.end());
    auto os_it = std::find_if(it->os_support.begin(), it->os_support.end(),
                              [](const auto& os) { return os.os == "macos"; });
    REQUIRE(os_it != it->os_support.end());
    CHECK(os_it->status == OsSupportStatus::kSupportedConstrained);
    CHECK(os_it->capture_method == "route_sysctl");
}

TEST_CASE("Echo schema: mapdrive graduated to constrained on macOS (getfsstat, "
         "outbound-live-only)",
          "[echo][schema][mapdrive]") {
    const auto& sources = capture_sources();
    auto it = std::find_if(sources.begin(), sources.end(),
                           [](const CaptureSourceDef& s) { return s.name == "mapdrive"; });
    REQUIRE(it != sources.end());
    auto os_it = std::find_if(it->os_support.begin(), it->os_support.end(),
                              [](const auto& os) { return os.os == "macos"; });
    REQUIRE(os_it != it->os_support.end());
    CHECK(os_it->status == OsSupportStatus::kSupportedConstrained);
    CHECK(os_it->capture_method == "getfsstat");
}

TEST_CASE("Echo schema: mapdrive is constrained on Windows (service logon session, "
          "per-profile hive history)",
          "[echo][schema][mapdrive]") {
    const auto& sources = capture_sources();
    auto it = std::find_if(sources.begin(), sources.end(),
                           [](const CaptureSourceDef& s) { return s.name == "mapdrive"; });
    REQUIRE(it != sources.end());
    auto os_it = std::find_if(it->os_support.begin(), it->os_support.end(),
                              [](const auto& os) { return os.os == "windows"; });
    REQUIRE(os_it != it->os_support.end());
    CHECK(os_it->status == OsSupportStatus::kSupportedConstrained);
    CHECK(os_it->capture_method == "wnet");
}

// ── #2204 unification: OsSupportStatus <-> the ABI4 descriptor enum ────────
//
// PR1.1 pins OsSupportStatus's four values 1:1 onto YuzuSupportLevel
// (sdk/include/yuzu/plugin.h) as the single source of truth; do_compatibility()
// (echo_plugin.cpp) derives its output from support_level_name() rather than
// keeping its own private switch. These tests anchor that pin so a future
// edit to either enum can't silently desynchronize the two — that would
// either misreport a source's status to operators or, worse, break
// echo_plugin.cpp's do_compatibility() switch silently (a value the switch
// doesn't expect maps through a shared function, so a compiler would catch
// an unhandled case at the ONE definition site, not at every call site).

TEST_CASE("Echo schema: OsSupportStatus values are pinned 1:1 to YuzuSupportLevel",
         "[echo][schema][abi4]") {
    CHECK(static_cast<int>(to_yuzu_support_level(OsSupportStatus::kSupported)) ==
         static_cast<int>(YUZU_SUPPORT_SUPPORTED));
    CHECK(static_cast<int>(to_yuzu_support_level(OsSupportStatus::kSupportedConstrained)) ==
         static_cast<int>(YUZU_SUPPORT_CONSTRAINED));
    CHECK(static_cast<int>(to_yuzu_support_level(OsSupportStatus::kPlanned)) ==
         static_cast<int>(YUZU_SUPPORT_PLANNED));
    CHECK(static_cast<int>(to_yuzu_support_level(OsSupportStatus::kUnsupported)) ==
         static_cast<int>(YUZU_SUPPORT_UNSUPPORTED));
    // The descriptor's own "no data" value is deliberately unreachable from a
    // registry row — every row always declares one of the four above.
    CHECK(static_cast<int>(YUZU_SUPPORT_UNDECLARED) == 0);
}

TEST_CASE("Echo schema: support_level_name matches do_compatibility()'s prior literal strings",
         "[echo][schema][abi4]") {
    // These four strings are do_compatibility()'s wire contract (the
    // `compatibility` action's 3rd column) — pinning them here means a
    // future edit to support_level_name() that silently changes them is
    // caught at the single shared definition, not per-call-site.
    CHECK(support_level_name(OsSupportStatus::kSupported) == "supported");
    CHECK(support_level_name(OsSupportStatus::kSupportedConstrained) == "constrained");
    CHECK(support_level_name(OsSupportStatus::kPlanned) == "planned");
    CHECK(support_level_name(OsSupportStatus::kUnsupported) == "unsupported");
}

TEST_CASE("Echo schema: every registered source's every OS row round-trips through "
         "support_level_name without hitting the undeclared fallback",
         "[echo][schema][abi4]") {
    // Exercises the real registry data (build_sources()) through the shared
    // conversion, proving no row's status value has drifted outside the
    // four declared OsSupportStatus values.
    for (const auto& src : capture_sources()) {
        for (const auto& os : src.os_support) {
            INFO("source=" << src.name << " os=" << os.os);
            CHECK(support_level_name(os.status) != "undeclared");
        }
    }
}

TEST_CASE("Echo schema: os_support_status looks up the per-OS row (#1846)", "[echo][schema]") {
    CHECK(os_support_status("perf", "windows") == OsSupportStatus::kSupported);
    CHECK(os_support_status("perf", "linux") == OsSupportStatus::kSupported);
    CHECK(os_support_status("perf", "macos") == OsSupportStatus::kPlanned);
    CHECK(os_support_status("procperf", "macos") == OsSupportStatus::kPlanned);
    CHECK_FALSE(os_support_status("perf", "plan9").has_value());
    CHECK_FALSE(os_support_status("nope", "linux").has_value());
}

TEST_CASE("Echo schema: supported_capture_method is registry-derived (#1846)", "[echo][schema]") {
    CHECK(supported_capture_method("perf", "windows") == "ntcounters");
    CHECK(supported_capture_method("perf", "linux") == "procfs");
    CHECK(supported_capture_method("perf", "macos") == "none");
    CHECK(supported_capture_method("nope", "linux") == "none");
}
