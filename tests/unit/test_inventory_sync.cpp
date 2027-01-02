// Agent daily-sync tests (ADR-0016): installed_apps output parsing, the action adapters, the v3
// sectioned collector (sections, deltas, commit-on-ack, bounded single-flight workers) and the
// SyncScheduler hash-skip / need_full / first-run state machine, hooks included (gRPC + KV
// injected -- no network). The writer's cross-side golden vectors are in
// test_installed_software_v3.cpp.

#include <catch2/catch_test_macros.hpp>

#include "collection_settings_agent.hpp" // the golden settings documents feed the collector switches
#include "installed_apps_inventory.hpp" // the plugin's own row builder feeds the publisher cases
#include "installed_apps_old_path_oracle.hpp" // parse_dpkg_inv_line / parse_rpm_inv_line (test-only since SAM-45)
#include "installed_software_v3.hpp"
#include "local_dispatcher.hpp"
#include "sync_canonical.hpp" // sha256_hex
#include "sync_scheduler.hpp"
#include "middleware_runner.hpp" // yuzu::middleware::run_leg: the REAL runner feeds the middleware cases
#include "msi_packages_inventory.hpp"
#include "pkg_inventory_parsers.hpp"
#include "runtimes_parsers.hpp"
#include "runtimes_python_parsers.hpp"
#include "sync_source_installed_software.hpp"
#include "test_helpers.hpp" // ScopeExit
#include "windows_optional_features_parsers.hpp"

#include <inventory_status_row.hpp>
#include <iso_date.hpp> // yuzu::shared::is_iso_date

#include <yuzu/plugin.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <optional>
#include <new>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

using yuzu::agent::AdaptedRows;
using yuzu::agent::CollectorTuning;
using yuzu::agent::CollectorWorkers;
using yuzu::agent::make_installed_software_source;
using yuzu::agent::parse_middleware_output;
using yuzu::agent::parse_msi_packages_list_inventory_output;
using yuzu::agent::parse_pkg_inventory_managers_output;
using yuzu::agent::parse_pkg_inventory_packages_output;
using yuzu::agent::parse_pkg_inventory_store_packages_output;
using yuzu::agent::parse_runtimes_dotnet_output;
using yuzu::agent::parse_runtimes_jvm_output;
using yuzu::agent::parse_runtimes_python_output;
using yuzu::agent::parse_windows_optional_features_output;
using yuzu::agent::parse_hardware_drivers_inventory_output;
using yuzu::agent::parse_installed_apps_output;
using yuzu::agent::sha256_hex;
using yuzu::agent::SwEntry;
using yuzu::agent::SyncPluginMap;
using yuzu::agent::SyncScheduler;
using yuzu::agent::SyncSource;

TEST_CASE("parse_installed_apps_output keeps inv| rows only", "[sync][parse]") {
    const std::string out =
        "inv|bash|5.2.21|Fedora Project|Mon 01 Jan 2026|package|rpm|0|3.fc40|x86_64|signed|"
        "fedora|40\n"
        "app|Chrome|119|Google|2026-01-01\n"            // legacy list row → dropped
        "user_app|bob|UserThing|1|Acme|2026-01-01\n"    // per-user → dropped
        "error|something failed\n"                      // error → dropped
        "inv|Google Chrome|126.0|Google LLC||app|windows||||||\n";
    auto entries = parse_installed_apps_output(out);
    REQUIRE(entries.size() == 2);
    CHECK(entries[0].name == "bash");
    CHECK(entries[0].version == "5.2.21");
    CHECK(entries[0].publisher == "Fedora Project");
    CHECK(entries[0].kind == "package");
    CHECK(entries[0].ecosystem == "rpm");
    CHECK(entries[0].epoch == "0");
    CHECK(entries[0].release == "3.fc40");
    CHECK(entries[0].arch == "x86_64");
    CHECK(entries[0].signature_status == "signed");
    CHECK(entries[0].distro_id == "fedora");
    CHECK(entries[0].distro_version == "40");
    CHECK(entries[1].name == "Google Chrome");
    CHECK(entries[1].kind == "app");
    CHECK(entries[1].ecosystem == "windows");
    CHECK(entries[1].install_date.empty()); // honest-empty, no "-" placeholder
    CHECK(entries[1].signature_status.empty());
}

TEST_CASE("parse_installed_apps_output tolerates short and over-long inv rows",
          "[sync][parse]") {
    SECTION("missing trailing tokens read as empty fields") {
        auto entries = parse_installed_apps_output("inv|OnlyName|1.0\n");
        REQUIRE(entries.size() == 1);
        CHECK(entries[0].name == "OnlyName");
        CHECK(entries[0].version == "1.0");
        CHECK(entries[0].publisher.empty());
        CHECK(entries[0].kind.empty());
        CHECK(entries[0].distro_version.empty());
    }
    SECTION("tokens past the 12th field are dropped, fields do not shift") {
        auto entries = parse_installed_apps_output(
            "inv|N|v|p|d|package|deb|1|2|amd64|sig|debian|12|EXTRA\n");
        REQUIRE(entries.size() == 1);
        CHECK(entries[0].name == "N");
        CHECK(entries[0].distro_id == "debian");
        CHECK(entries[0].distro_version == "12"); // EXTRA dropped — mirrors the
                                                  // server's parse past field 12
    }
    SECTION("empty-name rows are dropped") {
        CHECK(parse_installed_apps_output("inv||1.0\n").empty());
    }
}

namespace {

// A live agent wakes at least every kMaxTickSeconds. A single tick() far past a source's
// next_fire is a resume from sleep (SAM-19: re-armed with a spread, not fired at once), so a
// test that means "one interval later" walks the clock the way the agent's own loop does.
std::int64_t live_advance(SyncScheduler& sched, std::int64_t from, std::int64_t to,
                          const std::function<bool()>& done = {}) {
    std::int64_t t = from;
    while (t < to) {
        t = std::min(t + SyncScheduler::kMaxTickSeconds.count(), to);
        sched.tick(t);
        if (done && done())
            break;
    }
    return t;
}

} // namespace

TEST_CASE("SyncScheduler: first-run jitter, hash-skip, change, need_full", "[sync][scheduler]") {
    std::map<std::string, std::string> kv;
    auto kv_get = [&](const std::string& k) {
        auto it = kv.find(k);
        return it == kv.end() ? std::string{} : it->second;
    };
    auto kv_set = [&](const std::string& k, const std::string& v) { kv[k] = v; };

    int calls = 0;
    bool last_had_blob = false;
    std::vector<std::string> next_need; // what the server returns as need_full
    auto sender = [&](const std::vector<std::pair<std::string, std::string>>& /*hashes*/,
                      const std::vector<std::pair<std::string, std::string>>& blobs)
        -> std::optional<std::vector<std::string>> {
        ++calls;
        last_had_blob = !blobs.empty();
        return next_need; // non-nullopt = RPC success
    };

    std::string cur_hash = "h1";
    std::string cur_blob = "b1";
    SyncSource src;
    src.name = "installed_software";
    src.interval = std::chrono::seconds{86400};
    src.collect = [&]() -> std::optional<std::pair<std::string, std::string>> {
        return std::make_pair(cur_blob, cur_hash);
    };

    SyncScheduler sched("agent-1", kv_get, kv_set, sender);
    sched.add_source(src);

    // First tick only schedules the startup-jittered first fire — not yet due.
    sched.tick(1000);
    CHECK(calls == 0);

    // Past the max startup-jitter window (10 min) → due; first send is FULL
    // (no last_hash yet).
    sched.tick(1000 + 700);
    REQUIRE(calls == 1);
    CHECK(last_had_blob);

    // Unchanged content one interval later → hash-only (no blob).
    std::int64_t t2 = 1000 + 700 + 86400 + 1;
    live_advance(sched, 1700, t2);
    REQUIRE(calls == 2);
    CHECK_FALSE(last_had_blob);

    // Changed content → FULL.
    cur_hash = "h2";
    cur_blob = "b2";
    std::int64_t t3 = t2 + 86400 + 1;
    live_advance(sched, t2, t3);
    REQUIRE(calls == 3);
    CHECK(last_had_blob);

    // Server asks for a resend (need_full): this cycle is hash-only (unchanged),
    // but the scheduler then force-fulls on the next pass.
    next_need = {"installed_software"};
    std::int64_t t4 = t3 + 86400 + 1;
    t4 = live_advance(sched, t3, t4, [&] { return calls == 4; }); // stop at the nacked send
    REQUIRE(calls == 4);
    CHECK_FALSE(last_had_blob); // hash-only send that the server nacked

    next_need = {}; // server satisfied now
    // Past the jittered need_full reschedule (kMinTickSeconds + up to
    // kNeedFullJitterWindow).
    std::int64_t t5 = t4 + SyncScheduler::kMinTickSeconds.count() +
                      SyncScheduler::kNeedFullJitterWindow.count() + 1;
    sched.tick(t5);
    REQUIRE(calls == 5);
    CHECK(last_had_blob); // forced FULL resend
}

TEST_CASE("SyncScheduler: RPC failure does not advance state (retries)", "[sync][scheduler]") {
    std::map<std::string, std::string> kv;
    auto kv_get = [&](const std::string& k) {
        auto it = kv.find(k);
        return it == kv.end() ? std::string{} : it->second;
    };
    auto kv_set = [&](const std::string& k, const std::string& v) { kv[k] = v; };

    int calls = 0;
    bool fail = true;
    auto sender = [&](const std::vector<std::pair<std::string, std::string>>&,
                      const std::vector<std::pair<std::string, std::string>>&)
        -> std::optional<std::vector<std::string>> {
        ++calls;
        if (fail)
            return std::nullopt; // RPC failure
        return std::vector<std::string>{};
    };

    SyncSource src;
    src.name = "installed_software";
    src.interval = std::chrono::seconds{86400};
    src.collect = [&]() -> std::optional<std::pair<std::string, std::string>> {
        return std::make_pair(std::string{"b"}, std::string{"h"});
    };
    SyncScheduler sched("agent-2", kv_get, kv_set, sender);
    sched.add_source(src);

    sched.tick(1000);          // schedule
    sched.tick(1000 + 700);    // due → send, but RPC fails
    REQUIRE(calls == 1);
    // State not advanced: a soon retry (within the clamped tick window) sends again.
    fail = false;
    sched.tick(1000 + 700 + SyncScheduler::kMinTickSeconds.count());
    CHECK(calls == 2);
}

// --- Parsing edge cases (clamp / separators / empty-name / empty inventory) ---

TEST_CASE("clamp_field strips framing separators and truncates over-long fields",
          "[sync][parse]") {
    // 0x1F (field sep) and 0x1E (record sep) embedded in a field must be stripped
    // so a value can never corrupt the canonical wire structure the server splits
    // on. (octal \037 == 0x1F, \036 == 0x1E. Literals are split after an escape
    // where a digit follows: MSVC C4125, #5334.)
    auto e = parse_installed_apps_output(std::string("inv|na\037me|1\036" "2|pub|d\n"));
    REQUIRE(e.size() == 1);
    CHECK(e[0].name == "name");    // 0x1F stripped
    CHECK(e[0].version == "12");   // 0x1E stripped

    std::string longname(2000, 'x');
    auto e2 = parse_installed_apps_output("inv|" + longname + "|1|p|d\n");
    REQUIRE(e2.size() == 1);
    CHECK(e2[0].name.size() == 1024); // truncated to kV3MaxFieldLen
}

TEST_CASE("clamp_field truncates on a UTF-8 codepoint boundary, not mid-sequence (UP-10)",
          "[sync][parse]") {
    // A 2-byte 'é' (0xC3 0xA9) straddling the 1024-byte cut must be dropped WHOLE,
    // not split into a lone lead byte 0xC3 — invalid UTF-8 would make PostgreSQL's
    // TEXT column reject the row → permanent need_full loop (governance UP-10).
    std::string name = std::string(1023, 'a') + "\xc3\xa9"; // 1025 bytes; é at [1023,1024]
    auto e = parse_installed_apps_output("inv|" + name + "|1|p|d\n");
    REQUIRE(e.size() == 1);
    CHECK(e[0].name == std::string(1023, 'a')); // é dropped whole; no trailing 0xC3
    CHECK(e[0].name.size() == 1023);
}

TEST_CASE("clamp_field scrubs invalid UTF-8 to U+FFFD before hashing (UP-IN1)",
          "[sync][parse]") {
    // cp1252 "Café" = 43 61 66 E9; the lone 0xE9 is invalid UTF-8 and PostgreSQL's
    // TEXT column rejects it (22021) → the whole full-replace rolls back → kError →
    // the agent resends the identical poison forever. clamp_field must replace any
    // invalid byte with U+FFFD (EF BF BD) so the canonical blob the agent hashes is
    // valid UTF-8 and the server stores it. This scrub MUST run before truncation
    // and match the server's parse_software_blob byte-for-byte.
    auto e = parse_installed_apps_output(std::string("inv|Caf\xe9|1|Acme|2020\n"));
    REQUIRE(e.size() == 1);
    CHECK(e[0].name == std::string("Caf\xef\xbf\xbd")); // 0xE9 → U+FFFD
    CHECK(e[0].name.find('\xe9') == std::string::npos); // no raw byte survives
    // The whole written record is valid UTF-8 (no stray invalid byte).
    CHECK(yuzu::agent::v3_record(e[0]).find('\xe9') == std::string::npos);
}

// Raw bytes exercising EVERY PG-strict rejection branch (overlong, surrogate,
// > U+10FFFF, stray lead) plus valid 2- and 4-byte passthrough, and the EXACT
// expected scrub output. These two literals are duplicated verbatim in the server
// suite (test_software_inventory_store.cpp) — the whole anti-loop contract rests on
// the agent's clamp_field and the server's parse_software_blob scrubbing IDENTICALLY,
// and this pins both copies to the same spec so editing one without the other fails
// a test (gov Gate-8 cpp-safety/unhappy-path drift guard).
namespace {
const std::string kScrubVectorRaw = std::string("X") + "\xc0\x80" + // overlong NUL → 2× U+FFFD
                                    "\xed\xa0\x80" +                 // lone surrogate U+D800 → 3×
                                    "\xf4\x90\x80\x80" +             // > U+10FFFF → 4×
                                    "\xc3\xa9" +                     // é valid 2-byte (passthrough)
                                    "\xf0\x9f\x98\x80" +             // 😀 valid 4-byte (passthrough)
                                    "\xf5";                          // invalid lead → 1×
const std::string kScrubVectorExpected =
    std::string("X") + "\xef\xbf\xbd\xef\xbf\xbd" +                       // C0 80
    "\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd" +                              // ED A0 80
    "\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd" +                  // F4 90 80 80
    "\xc3\xa9" + "\xf0\x9f\x98\x80" + "\xef\xbf\xbd";                     // é 😀 F5
} // namespace

TEST_CASE("clamp_field scrub: PG-strict edge-branch parity vector (UP-IN1 drift guard)",
          "[sync][parse]") {
    auto e = parse_installed_apps_output("inv|" + kScrubVectorRaw + "|1|p|d\n");
    REQUIRE(e.size() == 1);
    CHECK(e[0].name == kScrubVectorExpected);
}

TEST_CASE("collect skips an empty inventory rather than wiping stored rows (UP-IN6)",
          "[sync][parse]") {
    // A transient empty parse (plugin hiccup / "No applications found" sentinel) must
    // NOT be turned into an empty full payload — that would DELETE the agent's stored
    // inventory and the server would record the wipe as a successful store. The
    // collector returns nullopt on an empty parse; here we assert the parse itself is
    // empty for the sentinel so the guard upstream fires.
    auto e = parse_installed_apps_output("app|No applications found|-|-|-|-|-\n");
    CHECK(e.empty());
}

TEST_CASE("a name that becomes empty after clamping is dropped (UP-1 hash parity)",
          "[sync][parse]") {
    // A separator-only name clamps to "" — the server's parse_software_blob drops
    // empty-name rows, so the agent must too, or the two canonical hashes diverge
    // and the source is stuck always-full.
    auto e = parse_installed_apps_output(std::string("inv|\037|1|p|d\ninv|Real|2|q|e\n"));
    REQUIRE(e.size() == 1);
    CHECK(e[0].name == "Real");
}

TEST_CASE("empty inventory parses to no entries and a stable empty hash",
          "[sync][parse]") {
    // A host with zero machine-scope apps must still hash-skip cleanly, not look
    // broken: an empty list hashes the well-known SHA-256 of "".
    auto e = parse_installed_apps_output(
        "user_app|x|y|1|p|d\napp|No applications found|-|-|-|-|-\n");
    CHECK(e.empty());
    CHECK(yuzu::agent::v3_section_hash({}) == sha256_hex(""));
    CHECK(sha256_hex("") ==
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

TEST_CASE("parse_installed_apps_output reads the 14th token as install_location",
          "[sync][parse]") {
    auto e = parse_installed_apps_output(
        "inv|Alpha|1|Pub|d|app|windows|||x64||||C:\\Program Files\\Alpha\n"
        "inv|Old|1|Pub|d|app|windows||||||\n"            // the previous 13-token layout
        "inv|Extra|1|Pub|d|app|windows|||x64||||/opt/x|JUNK\n");
    REQUIRE(e.size() == 3);
    CHECK(e[0].install_location == "C:\\Program Files\\Alpha");
    CHECK(e[1].install_location.empty());
    CHECK(e[2].install_location == "/opt/x"); // tokens past the 14th are dropped
}

// --- LocalDispatcher capture_cap plumbing (regression: the parameter must
//     actually reach CommandContextImpl's enforcement point, not just widen
//     the call signature) ---

namespace {
// A minimal, statically-allocated plugin descriptor whose "bulk" action
// writes ~3 MiB of output via the real yuzu_ctx_write_output C ABI path —
// enough to exceed LocalDispatcher::kCaptureMaxBytes (2 MiB) but stay under
// the 3.5 MiB cap the installed_software sync source passes for its own
// dispatch (sync_source_installed_software.cpp).
int bulk_execute(YuzuCommandContext* ctx, const char* /*action*/, const YuzuParam* /*params*/,
                 std::size_t /*param_count*/) {
    const std::string chunk(65536, 'x'); // 64 KiB
    for (int i = 0; i < 48; ++i)         // 48 * 64 KiB = 3 MiB
        yuzu_ctx_write_output(ctx, chunk.c_str());
    return 0;
}

const char* const kBulkActions[] = {"bulk", nullptr};

const YuzuPluginDescriptor kBulkDescriptor = {
    /*abi_version=*/YUZU_PLUGIN_ABI_VERSION,
    /*name=*/"bulk_test_fixture",
    /*version=*/"1.0.0",
    /*description=*/"test-only bulk-output fixture",
    /*actions=*/kBulkActions,
    /*init=*/nullptr,
    /*shutdown=*/nullptr,
    /*execute=*/bulk_execute,
    /*sdk_version=*/nullptr,
};
} // namespace

TEST_CASE("LocalDispatcher::run's capture_cap parameter actually bounds capture "
          "(regression: dispatch_with_capture must not discard it)",
          "[sync][local_dispatcher]") {
    using yuzu::agent::LocalDispatcher;

    SECTION("default cap (2 MiB) truncates a ~3 MiB payload") {
        LocalDispatcher dispatcher;
        LocalDispatcher::Result r = dispatcher.run(&kBulkDescriptor, "bulk");
        CHECK(r.rc == 0);
        CHECK(r.truncated);
    }

    SECTION("an explicit larger cap (3.5 MiB) accepts the same ~3 MiB payload untruncated") {
        LocalDispatcher dispatcher;
        constexpr std::size_t kInventoryCaptureCap = 3'670'016; // matches the sync source's cap
        LocalDispatcher::Result r = dispatcher.run(&kBulkDescriptor, "bulk", {}, kInventoryCaptureCap);
        CHECK(r.rc == 0);
        CHECK_FALSE(r.truncated);
        CHECK(r.captured.size() > 2u * 1024 * 1024); // genuinely exceeds the default cap
    }
}

// --- Scheduler edge cases (phase spread, full-floor, collect-nothing) ---

namespace {
// First scheduled fire (epoch s) for a fresh agent at now=1000, read straight
// from the injected KV — exercises the startup-jitter offset path.
std::int64_t first_fire_for(const std::string& agent) {
    std::map<std::string, std::string> kv;
    auto g = [&](const std::string& k) {
        auto it = kv.find(k);
        return it == kv.end() ? std::string{} : it->second;
    };
    auto s = [&](const std::string& k, const std::string& v) { kv[k] = v; };
    SyncScheduler sched(agent, g, s,
                        [](const std::vector<std::pair<std::string, std::string>>&,
                           const std::vector<std::pair<std::string, std::string>>&)
                            -> std::optional<std::vector<std::string>> {
                            return std::vector<std::string>{};
                        });
    SyncSource src;
    src.name = "installed_software";
    src.interval = std::chrono::seconds{86400};
    src.collect = []() -> std::optional<std::pair<std::string, std::string>> {
        return std::make_pair(std::string{"b"}, std::string{"h"});
    };
    sched.add_source(src);
    sched.tick(1000); // schedules the startup-jittered first fire (does not send)
    return std::strtoll(kv["sync.installed_software.next_fire"].c_str(), nullptr, 10);
}
} // namespace

TEST_CASE("SyncScheduler: per-agent phase offset spreads the fleet, stable per agent",
          "[sync][scheduler]") {
    // Reboot stability: the same agent_id always lands on the same offset (a
    // restart must not re-cluster the fleet — ADR-0016 §3).
    CHECK(first_fire_for("agent-stable") == first_fire_for("agent-stable"));

    // Spread: many agents land on many distinct first-fire times, all within the
    // startup-jitter window.
    std::set<std::int64_t> fires;
    for (int i = 0; i < 50; ++i)
        fires.insert(first_fire_for("agent-" + std::to_string(i)));
    // FNV-1a over the fixed ids "agent-0".."agent-49" is deterministic — this is
    // not a probabilistic check; it yields the same distinct count every run.
    CHECK(fires.size() > 20);
    for (auto f : fires) {
        CHECK(f >= 1000);
        CHECK(f < 1000 + SyncScheduler::kStartupJitterWindow.count());
    }
}

TEST_CASE("SyncScheduler: weekly full-floor resends a full payload even when unchanged",
          "[sync][scheduler]") {
    std::map<std::string, std::string> kv;
    auto g = [&](const std::string& k) {
        auto it = kv.find(k);
        return it == kv.end() ? std::string{} : it->second;
    };
    auto s = [&](const std::string& k, const std::string& v) { kv[k] = v; };
    int calls = 0;
    bool last_had_blob = false;
    auto sender = [&](const std::vector<std::pair<std::string, std::string>>&,
                      const std::vector<std::pair<std::string, std::string>>& blobs)
        -> std::optional<std::vector<std::string>> {
        ++calls;
        last_had_blob = !blobs.empty();
        return std::vector<std::string>{};
    };
    SyncSource src;
    src.name = "installed_software";
    src.interval = std::chrono::seconds{86400};
    src.collect = []() -> std::optional<std::pair<std::string, std::string>> {
        return std::make_pair(std::string{"b"}, std::string{"h"}); // never changes
    };
    SyncScheduler sched("agent-floor", g, s, sender);
    sched.add_source(src);

    sched.tick(1000);
    sched.tick(1000 + 700); // first send → FULL (last_full = 1700)
    REQUIRE(calls == 1);
    REQUIRE(last_had_blob);

    live_advance(sched, 1700, 1700 + 86400 + 1); // unchanged, within the floor → hash-only
    REQUIRE(calls == 2);
    REQUIRE_FALSE(last_had_blob);

    // Daily hash-only syncs through the week, never a blob while inside the floor.
    bool any_blob = false;
    std::int64_t t = 1700 + 86400 + 1;
    const std::int64_t floor_at = 1700 + SyncScheduler::kFullFloor.count();
    while (t < floor_at) {
        const int before = calls;
        t = std::min(t + SyncScheduler::kMaxTickSeconds.count(), floor_at);
        sched.tick(t);
        any_blob = any_blob || (calls != before && last_had_blob);
    }
    CHECK_FALSE(any_blob);

    // Past last_full + kFullFloor, still unchanged → the next sync is a forced FULL.
    live_advance(sched, floor_at, floor_at + 86400 + 1, [&] { return last_had_blob; });
    CHECK(last_had_blob);
}

TEST_CASE("SyncScheduler: a no_full_floor source stays hash-only past the weekly floor; a floor source "
          "still resends",
          "[sync][scheduler]") {
    for (const bool exempt : {true, false}) {
        INFO("no_full_floor = " << exempt);
        std::map<std::string, std::string> kv;
        auto g = [&](const std::string& k) {
            auto it = kv.find(k);
            return it == kv.end() ? std::string{} : it->second;
        };
        auto s = [&](const std::string& k, const std::string& v) { kv[k] = v; };
        int calls = 0;
        bool last_had_blob = false;
        auto sender = [&](const std::vector<std::pair<std::string, std::string>>&,
                          const std::vector<std::pair<std::string, std::string>>& blobs)
            -> std::optional<std::vector<std::string>> {
            ++calls;
            last_had_blob = !blobs.empty();
            return std::vector<std::string>{};
        };
        SyncSource src;
        src.name = "installed_software";
        src.interval = std::chrono::seconds{86400};
        src.no_full_floor = exempt;
        src.collect = []() -> std::optional<std::pair<std::string, std::string>> {
            return std::make_pair(std::string{"b"}, std::string{"h"}); // never changes
        };
        SyncScheduler sched("agent-nofloor", g, s, sender);
        sched.add_source(src);

        sched.tick(1000);
        sched.tick(1000 + 700); // first send → FULL (last_full = 1700)
        REQUIRE(calls == 1);
        REQUIRE(last_had_blob);

        // Walk the clock the way the live agent does, to a day past the weekly floor.
        bool blob_after_first = false;
        std::int64_t t = 1700;
        const std::int64_t end = 1700 + SyncScheduler::kFullFloor.count() + 86400 + 1;
        while (t < end) {
            const int before = calls;
            t = std::min(t + SyncScheduler::kMaxTickSeconds.count(), end);
            sched.tick(t);
            blob_after_first = blob_after_first || (calls != before && last_had_blob);
        }
        CHECK(blob_after_first == !exempt);
    }
}

TEST_CASE("emit_sync_completeness_unknown_tag publishes only a positive count of at most nine digits",
          "[sync][scheduler]") {
    const auto tag = [](std::optional<std::string> v) {
        std::map<std::string, std::string> tags;
        yuzu::agent::emit_sync_completeness_unknown_tag(
            tags, [&v](const std::string& k) -> std::optional<std::string> {
                if (k == "sync.installed_software.completeness_unknown_total")
                    return v;
                return std::nullopt;
            });
        return tags;
    };
    CHECK(tag(std::nullopt).empty());
    for (const char* bad : {"", "0", "abc", "-1", "1234567890", "1 2"}) {
        INFO("value " << bad);
        CHECK(tag(std::string(bad)).empty());
    }
    const auto t = tag(std::string("7"));
    REQUIRE(t.size() == 1);
    CHECK(t.at("yuzu.sync.installed_software.completeness_unknown_total") == "7");
    CHECK(tag(std::string("999999999")).size() == 1);
}

TEST_CASE("SyncScheduler: collect returning nothing sends no RPC and retries next interval",
          "[sync][scheduler]") {
    std::map<std::string, std::string> kv;
    auto g = [&](const std::string& k) {
        auto it = kv.find(k);
        return it == kv.end() ? std::string{} : it->second;
    };
    auto s = [&](const std::string& k, const std::string& v) { kv[k] = v; };
    int calls = 0;
    auto sender = [&](const std::vector<std::pair<std::string, std::string>>&,
                      const std::vector<std::pair<std::string, std::string>>&)
        -> std::optional<std::vector<std::string>> {
        ++calls;
        return std::vector<std::string>{};
    };
    SyncSource src;
    src.name = "installed_software";
    src.interval = std::chrono::seconds{86400};
    src.collect = []() -> std::optional<std::pair<std::string, std::string>> {
        return std::nullopt; // source unavailable (e.g. plugin not loaded)
    };
    SyncScheduler sched("agent-nocollect", g, s, sender);
    sched.add_source(src);

    sched.tick(1000);       // schedule
    sched.tick(1000 + 700); // due, but collect yields nothing → no send
    CHECK(calls == 0);
    // Retry is rescheduled one interval out (now + interval), not hammered.
    CHECK(std::strtoll(kv["sync.installed_software.next_fire"].c_str(), nullptr, 10) ==
          1700 + 86400);
    // The skip is visible: counted, with no reason (this source cannot classify).
    CHECK(kv["sync.installed_software.skip_streak"] == "1");
    CHECK(kv["sync.installed_software.last_skip"] == "");
}

namespace {
// Fake KV + sender + a source whose collect skips or succeeds on demand.
struct SkipRig {
    std::map<std::string, std::string> kv;
    std::vector<std::pair<std::string, std::string>> writes;
    int sends{0};
    int collects{0};
    bool skip{true};
    std::string reason;
    std::function<void()> on_send;

    SyncScheduler::KvGetFn getter() {
        return [this](const std::string& k) {
            auto it = kv.find(k);
            return it == kv.end() ? std::string{} : it->second;
        };
    }
    SyncScheduler::KvSetFn setter() {
        return [this](const std::string& k, const std::string& v) {
            kv[k] = v;
            writes.emplace_back(k, v);
        };
    }
    SyncScheduler::SenderFn sender() {
        return [this](const std::vector<std::pair<std::string, std::string>>&,
                      const std::vector<std::pair<std::string, std::string>>&)
                   -> std::optional<std::vector<std::string>> {
            ++sends;
            if (on_send)
                on_send();
            return std::vector<std::string>{};
        };
    }
    SyncSource source(bool backoff, std::int64_t interval_s) {
        SyncSource src;
        src.name = "installed_software";
        src.interval = std::chrono::seconds{interval_s};
        src.skip_backoff = backoff;
        src.collect = [this]() -> std::optional<std::pair<std::string, std::string>> {
            ++collects;
            if (skip)
                return std::nullopt;
            return std::make_pair(std::string{"b"}, std::string{"h"});
        };
        src.skip_reason = [this] { return reason; };
        return src;
    }
    std::int64_t next_fire() {
        return std::strtoll(kv["sync.installed_software.next_fire"].c_str(), nullptr, 10);
    }
    std::optional<std::string> get_opt(const std::string& k) {
        auto it = kv.find(k);
        if (it == kv.end())
            return std::nullopt;
        return it->second;
    }
};

std::map<std::string, std::string> skip_tags(SkipRig& rig) {
    std::map<std::string, std::string> tags;
    yuzu::agent::emit_sync_skip_tags(
        tags, std::vector<std::string>{"installed_software", "other"},
        [&rig](const std::string& k) { return rig.get_opt(k); });
    return tags;
}
} // namespace

TEST_CASE("sanitize_skip_reason keeps the token alphabet and bounds the length",
          "[sync][scheduler][skip]") {
    using yuzu::agent::sanitize_skip_reason;
    CHECK(sanitize_skip_reason("bad status") == "bad_status");
    CHECK(sanitize_skip_reason("pkg_inventory.packages:rc=1") == "pkg_inventory.packages:rc=1");
    CHECK(sanitize_skip_reason("a,b-c.D:9=_") == "a,b-c.D:9=_");
    CHECK(sanitize_skip_reason("x/y z\n\t") == "x_y_z__");
    CHECK(sanitize_skip_reason(std::string(70, 'a')) == std::string(64, 'a'));
    CHECK(sanitize_skip_reason("") == "");
}

TEST_CASE("SyncScheduler: a skip persists the sanitised reason and bumps the streak",
          "[sync][scheduler][skip]") {
    SkipRig rig;
    rig.reason = "pkg_inventory.packages: bad status";
    SyncScheduler sched("agent-skip", rig.getter(), rig.setter(), rig.sender());
    sched.add_source(rig.source(false, 86400));
    sched.tick(1000);
    sched.tick(1700);
    CHECK(rig.kv["sync.installed_software.skip_streak"] == "1");
    CHECK(rig.kv["sync.installed_software.last_skip"] == "pkg_inventory.packages:_bad_status");
}

TEST_CASE("SyncScheduler: a successful collect clears the skip before the send and restarts "
          "the budget",
          "[sync][scheduler][skip]") {
    const std::string agent = "agent-recover";
    SkipRig rig;
    rig.reason = "r:1";
    SyncScheduler sched(agent, rig.getter(), rig.setter(), rig.sender());
    sched.add_source(rig.source(true, 86400));
    sched.tick(1000);
    std::int64_t now = 1700;
    for (int i = 0; i < 3; ++i) {
        sched.tick(now);
        now = rig.next_fire();
    }
    REQUIRE(rig.kv["sync.installed_software.skip_streak"] == "3");

    rig.skip = false;
    bool cleared_before_send = false;
    rig.on_send = [&] {
        cleared_before_send = rig.kv["sync.installed_software.skip_streak"] == "0" &&
                              rig.kv["sync.installed_software.last_skip"].empty();
    };
    sched.tick(now);
    REQUIRE(rig.sends == 1);
    CHECK(cleared_before_send);
    CHECK(rig.kv["sync.installed_software.skip_streak"] == "0");
    CHECK(rig.kv["sync.installed_software.last_skip"] == "");

    rig.skip = true;
    now = rig.next_fire();
    sched.tick(now);
    CHECK(rig.kv["sync.installed_software.skip_streak"] == "1");
    // Fresh budget: 1 h again (the success put next_fire on a phase slot, a full day ahead).
    CHECK(rig.next_fire() == now + 3600);
}

TEST_CASE("SyncScheduler: a forced skip records nothing itself; the next batch pass records it "
          "once",
          "[sync][scheduler][skip]") {
    SkipRig rig;
    rig.reason = "r:forced";
    SyncScheduler sched("agent-forced", rig.getter(), rig.setter(), rig.sender());
    sched.add_source(rig.source(true, 86400));
    sched.tick(1000);
    REQUIRE_FALSE(sched.request_now("installed_software").empty());
    sched.tick(1700);
    CHECK(rig.collects == 1);
    CHECK(rig.kv["sync.installed_software.skip_streak"] == "0"); // the forced path records no skip
    CHECK(rig.next_fire() == 1700);                              // still due: retries next tick
    // The batch pass re-collects and records the skip exactly once, so one click costs one
    // backoff rung and one extra collection.
    sched.tick(1701);
    CHECK(rig.collects == 2);
    CHECK(rig.kv["sync.installed_software.skip_streak"] == "1");
    CHECK(rig.kv["sync.installed_software.last_skip"] == "r:forced");
}

TEST_CASE("SyncScheduler: skip_backoff from a phase slot retries at literal 1h 2h 4h 8h "
          "then the next slot",
          "[sync][scheduler][skip]") {
    const std::string agent = "agent-literal";
    const std::int64_t interval = 86400;
    SkipRig rig;
    rig.reason = "r:1";
    SyncScheduler sched(agent, rig.getter(), rig.setter(), rig.sender());
    sched.add_source(rig.source(true, interval));
    sched.tick(1000);

    // Start exactly on a daily phase slot so the next slot is a full day away: a
    // successful collect leaves next_fire on one (apply_ack), taken from production.
    rig.skip = false;
    sched.tick(rig.next_fire());
    REQUIRE(rig.sends == 1);
    rig.skip = true;
    const std::int64_t start = rig.next_fire(); // apply_ack put next_fire on a phase slot
    sched.tick(start);
    CHECK(rig.next_fire() == start + 3600);
    sched.tick(start + 3600);
    CHECK(rig.next_fire() == start + 3600 + 7200);
    sched.tick(start + 3 * 3600);
    CHECK(rig.next_fire() == start + 3 * 3600 + 14400);
    sched.tick(start + 7 * 3600);
    CHECK(rig.next_fire() == start + 7 * 3600 + 28800);
    sched.tick(start + 15 * 3600);
    CHECK(rig.next_fire() == start + interval); // 16h would overshoot: the slot wins
    sched.tick(start + interval);
    CHECK(rig.next_fire() == start + 2 * interval); // budget spent: one attempt per day
    CHECK(rig.kv["sync.installed_software.skip_streak"] == "6");
    for (int day = 2; day <= 5; ++day) { // streak uncapped, still exactly one attempt per slot
        sched.tick(start + day * interval);
        INFO("day " << day);
        CHECK(rig.next_fire() == start + (day + 1) * interval);
        CHECK(rig.kv["sync.installed_software.skip_streak"] == std::to_string(5 + day));
    }
}

TEST_CASE("SyncScheduler: an off-slot first skip is capped at the slot and then the doubling "
          "continues",
          "[sync][scheduler][skip]") {
    const std::string agent = "agent-offslot";
    const std::int64_t interval = 86400;
    const std::int64_t h = 3600;

    // A probe scheduler learns this agent's daily phase slot from production: a
    // successful collect leaves next_fire on one (apply_ack).
    SkipRig probe;
    probe.skip = false;
    SyncScheduler s0(agent, probe.getter(), probe.setter(), probe.sender());
    s0.add_source(probe.source(true, interval));
    s0.tick(10 * interval);
    s0.tick(probe.next_fire());
    REQUIRE(probe.sends == 1);
    const std::int64_t slot = probe.next_fire();
    const std::int64_t start = slot - 10 * h; // the first skip lands 10 h before that slot

    // A second scheduler (same agent id, so the same phase) over a KV pre-seeded to be due at
    // `start`. Expected next_fire = min(next slot, now + (1 h << (streak - 1))):
    //   streak 1: min(slot, start + 1 h)           = start + 1 h
    //   streak 2: min(slot, start + 1 h + 2 h)     = start + 3 h
    //   streak 3: min(slot, start + 3 h + 4 h)     = start + 7 h
    //   streak 4: min(slot, start + 7 h + 8 h)     = slot (start + 10 h < start + 15 h)
    //   streak 5: at the slot, min(slot + 24 h, slot + 16 h) = slot + 16 h (not capped)
    //   streak 6: budget spent -> the next slot after slot + 16 h = slot + 24 h
    SkipRig rig;
    rig.reason = "r:1";
    rig.kv["sync.installed_software.next_fire"] = std::to_string(start);
    SyncScheduler sched(agent, rig.getter(), rig.setter(), rig.sender());
    sched.add_source(rig.source(true, interval));
    sched.tick(start);
    CHECK(rig.next_fire() == start + 1 * h);
    sched.tick(start + 1 * h);
    CHECK(rig.next_fire() == start + 3 * h);
    sched.tick(start + 3 * h);
    CHECK(rig.next_fire() == start + 7 * h);
    sched.tick(start + 7 * h);
    CHECK(rig.next_fire() == slot); // 8 h would overshoot: the slot wins
    sched.tick(slot);
    CHECK(rig.next_fire() == slot + 16 * h); // the fifth wait is NOT capped from an off-slot start
    sched.tick(slot + 16 * h);
    CHECK(rig.next_fire() == slot + interval); // budget spent: the next slot
    CHECK(rig.kv["sync.installed_software.skip_streak"] == "6");
}

TEST_CASE("SyncScheduler: forced recovery clears skip state before a failed RPC",
          "[sync][scheduler][skip]") {
    SkipRig rig;
    rig.reason = "r:1";
    bool saw_send = false;
    SyncScheduler sched(
        "agent-forced-recovery", rig.getter(), rig.setter(),
        [&](const std::vector<std::pair<std::string, std::string>>&,
            const std::vector<std::pair<std::string, std::string>>&)
            -> std::optional<std::vector<std::string>> {
            saw_send = true;
            CHECK(rig.kv["sync.installed_software.skip_streak"] == "0");
            CHECK(rig.kv["sync.installed_software.last_skip"].empty());
            return std::nullopt; // RPC failure
        });
    sched.add_source(rig.source(true, 86400));
    sched.tick(1000);
    sched.tick(1700);
    REQUIRE(rig.kv["sync.installed_software.skip_streak"] == "1");
    REQUIRE_FALSE(skip_tags(rig).empty());

    rig.skip = false;
    REQUIRE_FALSE(sched.request_now("installed_software").empty());
    sched.tick(1701);
    REQUIRE(saw_send);
    CHECK(rig.kv["sync.installed_software.skip_streak"] == "0");
    CHECK(rig.kv["sync.installed_software.last_skip"].empty());
    CHECK(skip_tags(rig).empty());
}

TEST_CASE("SyncScheduler: skip state is written skip_streak then last_skip then next_fire and "
          "survives an interrupted write",
          "[sync][scheduler][skip]") {
    SkipRig rig;
    rig.reason = "r:1";
    SyncScheduler sched("agent-order", rig.getter(), rig.setter(), rig.sender());
    sched.add_source(rig.source(false, 86400));
    sched.tick(1000);
    const auto pre_kv = rig.kv; // pre-skip state, next_fire still in the past at 1700
    const std::size_t before = rig.writes.size();
    sched.tick(1700);
    REQUIRE(rig.writes.size() >= before + 3);
    CHECK(rig.writes[before].first == "sync.installed_software.skip_streak");
    CHECK(rig.writes[before + 1].first == "sync.installed_software.last_skip");
    CHECK(rig.writes[before + 2].first == "sync.installed_software.next_fire");

    // Kill after the first two writes: next_fire never advanced.
    SkipRig rig2;
    rig2.kv = pre_kv;
    rig2.kv[rig.writes[before].first] = rig.writes[before].second;
    rig2.kv[rig.writes[before + 1].first] = rig.writes[before + 1].second;
    rig2.reason = "r:1";
    const auto tags = skip_tags(rig2);
    CHECK(tags.at("yuzu.sync.installed_software.skip_streak") == "1");
    CHECK(tags.at("yuzu.sync.installed_software.last_skip") == "r:1");
    SyncScheduler sched2("agent-order", rig2.getter(), rig2.setter(), rig2.sender());
    sched2.add_source(rig2.source(false, 86400));
    sched2.tick(1701);
    CHECK(rig2.collects == 1); // fires again: the stale next_fire was still due
}

TEST_CASE("SyncScheduler: the persisted skip streak and reason survive a restart",
          "[sync][scheduler][skip]") {
    const std::string agent = "agent-restart";
    const std::string streak = "sync.installed_software.skip_streak";
    const std::string last = "sync.installed_software.last_skip";
    SkipRig rig;
    rig.reason = "r:1";
    SyncScheduler first(agent, rig.getter(), rig.setter(), rig.sender());
    first.add_source(rig.source(true, 86400));
    first.tick(1000);
    rig.skip = false;
    first.tick(rig.next_fire()); // a success leaves next_fire on a phase slot, a day ahead
    REQUIRE(rig.sends == 1);
    rig.skip = true;
    const std::int64_t start = rig.next_fire();
    first.tick(start);
    REQUIRE(rig.kv[streak] == "1");
    REQUIRE(rig.next_fire() == start + 3600);

    // A new scheduler over the same KV (an agent restart) continues the ladder: the loaded
    // streak is 1, so this skip is the second, waits 2 h, and replaces the reason.
    rig.reason = "r:2";
    SyncScheduler second(agent, rig.getter(), rig.setter(), rig.sender());
    second.add_source(rig.source(true, 86400));
    second.tick(start + 3600);
    CHECK(rig.kv[streak] == "2");
    CHECK(rig.kv[last] == "r:2");
    CHECK(rig.next_fire() == start + 3600 + 7200);

    // A third life recovers: a success after a restart leaves no skip state behind.
    rig.skip = false;
    SyncScheduler third(agent, rig.getter(), rig.setter(), rig.sender());
    third.add_source(rig.source(true, 86400));
    third.tick(rig.next_fire());
    REQUIRE(rig.sends == 2);
    CHECK(rig.kv[streak] == "0");
    CHECK(rig.kv[last].empty());
    CHECK(skip_tags(rig).empty());
}

TEST_CASE("SyncScheduler: a success clears a reason left behind a zero streak by an interrupted "
          "clear",
          "[sync][scheduler][skip]") {
    SkipRig rig;
    rig.kv["sync.installed_software.next_fire"] = "1000"; // due now
    rig.kv["sync.installed_software.skip_streak"] = "0";  // the streak write landed...
    rig.kv["sync.installed_software.last_skip"] = "r:old"; // ...the last_skip write did not
    rig.skip = false;
    SyncScheduler sched("agent-interrupted-clear", rig.getter(), rig.setter(), rig.sender());
    sched.add_source(rig.source(true, 86400));
    sched.tick(1000);
    REQUIRE(rig.sends == 1);
    CHECK(rig.kv["sync.installed_software.skip_streak"] == "0");
    CHECK(rig.kv["sync.installed_software.last_skip"].empty());
}

TEST_CASE("SyncScheduler: a corrupt negative skip streak is clamped on load",
          "[sync][scheduler][skip]") {
    const std::string agent = "agent-clamp";
    SkipRig rig;
    rig.reason = "r:1";
    SyncScheduler first(agent, rig.getter(), rig.setter(), rig.sender());
    first.add_source(rig.source(true, 86400));
    first.tick(1000);
    rig.skip = false;
    first.tick(rig.next_fire());
    REQUIRE(rig.sends == 1);
    rig.skip = true;
    const std::int64_t start = rig.next_fire();

    rig.kv["sync.installed_software.skip_streak"] = "-5"; // never reaches the backoff shift
    SyncScheduler second(agent, rig.getter(), rig.setter(), rig.sender());
    second.add_source(rig.source(true, 86400));
    second.tick(start);
    CHECK(rig.kv["sync.installed_software.skip_streak"] == "1"); // clamped to 0, then this skip
    CHECK(rig.next_fire() == start + 3600);
}

TEST_CASE("emit_sync_skip_tags publishes only a positive streak with a bounded reason",
          "[sync][scheduler][skip]") {
    SkipRig rig;
    const std::string sk = "sync.installed_software.skip_streak";
    const std::string lr = "sync.installed_software.last_skip";
    CHECK(skip_tags(rig).empty()); // nothing recorded

    rig.kv[sk] = "3";
    rig.kv[lr] = "pkg_inventory.packages:rc=1";
    auto tags = skip_tags(rig);
    CHECK(tags.size() == 2);
    CHECK(tags["yuzu.sync.installed_software.skip_streak"] == "3");
    CHECK(tags["yuzu.sync.installed_software.last_skip"] == "pkg_inventory.packages:rc=1");

    for (const char* bad : {"0", "abc", "-1", "1234567", ""}) {
        rig.kv[sk] = bad;
        INFO("streak " << bad);
        CHECK(skip_tags(rig).empty());
    }
    rig.kv[sk] = "7";
    rig.kv[lr] = "";
    CHECK(skip_tags(rig).empty());
    rig.kv.erase(lr);
    CHECK(skip_tags(rig).empty());
    rig.kv[lr] = std::string(65, 'x');
    CHECK(skip_tags(rig).empty());
    for (const char* bad : {"bad reason", "r:\xff", "r:\n"}) { // outside the write-time alphabet
        rig.kv[lr] = bad;
        INFO("reason " << bad);
        CHECK(skip_tags(rig).empty());
    }
    // The boundaries the sanitiser and the emitter agree on are published: a 64 B reason, a
    // 6-digit streak.
    rig.kv[sk] = "999999";
    rig.kv[lr] = std::string(64, 'x');
    tags = skip_tags(rig);
    CHECK(tags.size() == 2);
    CHECK(tags["yuzu.sync.installed_software.skip_streak"] == "999999");
    CHECK(tags["yuzu.sync.installed_software.last_skip"] == std::string(64, 'x'));
}

TEST_CASE("SyncScheduler: consecutive need_full nacks back off, reset on clean sync",
          "[sync][scheduler]") {
    // UP-5: a sustained server cold-cache / store outage must NOT resend full at a
    // flat 30s cadence forever. Each consecutive need_full doubles the delay; a
    // clean sync resets it. The per-(agent,source) jitter is constant across ticks
    // (same FNV input), so the delay GROWS monotonically across nacks.
    std::map<std::string, std::string> kv;
    auto g = [&](const std::string& k) {
        auto it = kv.find(k);
        return it == kv.end() ? std::string{} : it->second;
    };
    auto s = [&](const std::string& k, const std::string& v) { kv[k] = v; };
    bool nack = true;
    auto sender = [&](const std::vector<std::pair<std::string, std::string>>&,
                      const std::vector<std::pair<std::string, std::string>>&)
        -> std::optional<std::vector<std::string>> {
        return nack ? std::vector<std::string>{"installed_software"} : std::vector<std::string>{};
    };
    SyncSource src;
    src.name = "installed_software";
    src.interval = std::chrono::seconds{86400};
    src.collect = []() -> std::optional<std::pair<std::string, std::string>> {
        return std::make_pair(std::string{"b"}, std::string{"h"});
    };
    SyncScheduler sched("agent-backoff", g, s, sender);
    sched.add_source(src);

    auto next_fire = [&]() {
        return std::strtoll(kv["sync.installed_software.next_fire"].c_str(), nullptr, 10);
    };

    sched.tick(1000); // schedule first-run fire

    // Drive consecutive nacks, each tick exactly at the scheduled fire, recording
    // the rescheduled delay (next_fire - now).
    std::vector<std::int64_t> delays;
    std::int64_t t = next_fire();
    for (int i = 0; i < 4; ++i) {
        sched.tick(t);
        std::int64_t nf = next_fire();
        delays.push_back(nf - t);
        t = nf;
    }
    // Strictly increasing: 30+J, 60+J, 120+J, 240+J (jitter J constant).
    REQUIRE(delays.size() == 4);
    CHECK(delays[0] < delays[1]);
    CHECK(delays[1] < delays[2]);
    CHECK(delays[2] < delays[3]);
    // Bounded: never exceeds kMaxTickSeconds.
    for (auto d : delays)
        CHECK(d <= SyncScheduler::kMaxTickSeconds.count());

    // A clean sync resets the ladder back to zero.
    nack = false;
    sched.tick(t); // clean → streak reset, next_fire jumps ~a day out
    CHECK(std::strtoll(kv["sync.installed_software.nf_streak"].c_str(), nullptr, 10) == 0);
    // The next nack restarts the ladder at the floor (streak 1), not where it left off.
    nack = true;
    std::int64_t after_reset = next_fire();
    sched.tick(after_reset);
    CHECK(std::strtoll(kv["sync.installed_software.nf_streak"].c_str(), nullptr, 10) == 1);
    CHECK((next_fire() - after_reset) == delays[0]); // same delay as the very first nack
}

// Round-3 item 4 (sync-speed fix): a forced source (request_now) is sent in its
// OWN immediate RPC, decoupled from any other cadence-due source's collect() in
// the same tick — so an operator forcing the slow installed_software source no
// longer makes a fast, ALSO-forced-or-due source wait behind it, and vice versa.
namespace {
// A three-source fixture (fast_a, fast_b, slow) with a shared call log — each
// sender_ invocation records exactly which source names it carried, so a test
// can assert both the CALL COUNT (one per forced source, not one shared batch)
// and per-call CONTENTS (never more than one source unless it's the genuine
// cadence-due batch pass).
struct SchedulerFixture {
    std::map<std::string, std::string> kv;
    std::vector<std::vector<std::string>> calls; // one entry per sender_() invocation
    std::vector<int> collect_counts{0, 0, 0};    // fast_a, fast_b, slow
    bool fail_next = false;

    // Returns a heap-allocated scheduler — SyncScheduler holds a std::mutex
    // (pending_mu_) and is therefore neither copyable nor movable, so it can't
    // be returned by value from a factory function.
    std::unique_ptr<SyncScheduler> make() {
        auto kv_get = [this](const std::string& k) {
            auto it = kv.find(k);
            return it == kv.end() ? std::string{} : it->second;
        };
        auto kv_set = [this](const std::string& k, const std::string& v) { kv[k] = v; };
        auto sender = [this](const std::vector<std::pair<std::string, std::string>>& hashes,
                             const std::vector<std::pair<std::string, std::string>>&)
            -> std::optional<std::vector<std::string>> {
            std::vector<std::string> names;
            for (const auto& [n, h] : hashes)
                names.push_back(n);
            calls.push_back(names);
            if (fail_next) {
                fail_next = false;
                return std::nullopt;
            }
            return std::vector<std::string>{}; // no need_full
        };
        auto sched = std::make_unique<SyncScheduler>("agent-forced", kv_get, kv_set, sender);
        SyncSource fast_a;
        fast_a.name = "fast_a";
        fast_a.interval = std::chrono::seconds{86400};
        fast_a.collect = [this]() -> std::optional<std::pair<std::string, std::string>> {
            ++collect_counts[0];
            return std::make_pair(std::string{"ba"}, std::string{"ha"});
        };
        SyncSource fast_b;
        fast_b.name = "fast_b";
        fast_b.interval = std::chrono::seconds{86400};
        fast_b.collect = [this]() -> std::optional<std::pair<std::string, std::string>> {
            ++collect_counts[1];
            return std::make_pair(std::string{"bb"}, std::string{"hb"});
        };
        SyncSource slow;
        slow.name = "slow";
        slow.interval = std::chrono::seconds{86400};
        slow.collect = [this]() -> std::optional<std::pair<std::string, std::string>> {
            ++collect_counts[2];
            return std::make_pair(std::string{"bs"}, std::string{"hs"});
        };
        sched->add_source(fast_a);
        sched->add_source(fast_b);
        sched->add_source(slow);
        return sched;
    }
};
} // namespace

TEST_CASE("SyncScheduler: request_now(source) fires that source alone, "
          "not folded into a shared batch",
          "[sync][scheduler]") {
    SchedulerFixture fx;
    auto sched = fx.make();  // unique_ptr<SyncScheduler>
    sched->tick(1000); // schedule the startup-jittered first fire for all three — not due yet
    CHECK(fx.calls.empty());

    // Force only "slow" — nothing else is due yet at this timestamp.
    auto armed = sched->request_now("slow");
    REQUIRE(armed == std::vector<std::string>{"slow"});
    sched->tick(1000);

    REQUIRE(fx.calls.size() == 1);
    CHECK(fx.calls[0] == std::vector<std::string>{"slow"});
    // Only the forced source's collect() ran this tick — the other two are not
    // yet due and were never touched.
    CHECK(fx.collect_counts == std::vector<int>{0, 0, 1});
}

TEST_CASE("SyncScheduler: request_now(kAllSources) fires ONE RPC per source, "
          "fast sources before the slow one (registration order)",
          "[sync][scheduler]") {
    SchedulerFixture fx;
    auto sched = fx.make();  // unique_ptr<SyncScheduler>
    sched->tick(1000);
    CHECK(fx.calls.empty());

    auto armed = sched->request_now(SyncScheduler::kAllSources);
    REQUIRE(armed.size() == 3);
    sched->tick(1000);

    // THREE separate sender_ calls — never one shared batch of three — each
    // carrying exactly its own source, in REGISTRATION order (fast_a, fast_b,
    // slow) so a slow source registered last never blocks an earlier one's own
    // immediate RPC in the same tick.
    REQUIRE(fx.calls.size() == 3);
    CHECK(fx.calls[0] == std::vector<std::string>{"fast_a"});
    CHECK(fx.calls[1] == std::vector<std::string>{"fast_b"});
    CHECK(fx.calls[2] == std::vector<std::string>{"slow"});
    CHECK(fx.collect_counts == std::vector<int>{1, 1, 1}); // one collect() per source, no re-attempt
}

TEST_CASE("SyncScheduler: a forced source's own RPC failure retries next tick, "
          "without a second collect() attempt via the batch pass this tick",
          "[sync][scheduler]") {
    SchedulerFixture fx;
    auto sched = fx.make();  // unique_ptr<SyncScheduler>
    sched->tick(1000);
    (void)sched->request_now("slow");
    fx.fail_next = true; // the forced source's OWN RPC fails
    sched->tick(1000);

    REQUIRE(fx.calls.size() == 1);
    CHECK(fx.calls[0] == std::vector<std::string>{"slow"});
    // Exactly one collect() this tick — the failed forced send is NOT retried a
    // second time via the batch pass in the SAME tick.
    CHECK(fx.collect_counts == std::vector<int>{0, 0, 1});
    // force_full/next_fire were persisted by drain_pending BEFORE the send (so a
    // failed RPC still retries as forced on the next tick, matching the
    // pre-existing "persist before send" contract for the batch path).
    CHECK(fx.kv["sync.slow.force_full"] == "1");
    CHECK(std::strtoll(fx.kv["sync.slow.next_fire"].c_str(), nullptr, 10) == 1000);

    // Next tick at the same due time: the forced source is due again (next_fire
    // == now still) and is NOT re-armed via request_now — this exercises the
    // ordinary cadence-due batch path picking up a source whose next_fire is
    // already <= now, proving the earlier failure didn't wedge it.
    sched->tick(1000);
    REQUIRE(fx.calls.size() == 2);
    CHECK(fx.calls[1] == std::vector<std::string>{"slow"});
    CHECK(fx.collect_counts == std::vector<int>{0, 0, 2});
}

// ============================================================================
// Extended tail pins, action adapters and the multi-action collector
// ============================================================================

#ifndef YUZU_TEST_FIXTURE_DIR
#define YUZU_TEST_FIXTURE_DIR "tests/unit/fixtures"
#endif

namespace {
namespace fs = std::filesystem;
namespace pkg = yuzu::pkg_inventory;
namespace msi = yuzu::msi_packages::inventory;
using Status = AdaptedRows::Status;
// Lines strictly between `== action=<action>` and the next `== action=` /
// `[result_status]` line of a committed real capture. Never skips: a missing
// sample is a failure. The record counts pinned in the collector tests below are
// tied to the committed captures: re-measure them when a sample is refreshed.
std::string capture_section(const char* plugin, const char* sample, std::string_view action) {
    const fs::path p = fs::path(YUZU_PLUGIN_SRC_DIR) / plugin / "docs" / "samples" / sample;
    REQUIRE(fs::exists(p));
    std::ifstream in(p);
    std::string line;
    std::string out;
    bool on = false;
    const std::string want = "== action=" + std::string(action);
    while (std::getline(in, line)) {
        if (line.rfind("== action=", 0) == 0) {
            on = (line == want);
            continue;
        }
        if (line.rfind("[result_status]", 0) == 0) {
            on = false;
            continue;
        }
        if (on)
            out += line + '\n';
    }
    REQUIRE_FALSE(out.empty());
    return out;
}

std::string nl(std::initializer_list<std::string> lines) {
    std::string out;
    for (const auto& l : lines)
        out += l + '\n';
    return out;
}

std::vector<std::string> records_of(const std::string& blob) {
    std::vector<std::string> recs;
    std::size_t pos = 0;
    while (pos < blob.size()) {
        const std::size_t e = blob.find('\x1e', pos);
        recs.push_back(blob.substr(pos, e - pos));
        pos = e + 1;
    }
    return recs;
}

std::vector<std::string> fields_of(const std::string& rec) {
    std::vector<std::string> f;
    std::size_t pos = 0;
    for (;;) {
        const std::size_t e = rec.find('\x1f', pos);
        if (e == std::string::npos) {
            f.push_back(rec.substr(pos));
            return f;
        }
        f.push_back(rec.substr(pos, e - pos));
        pos = e + 1;
    }
}

// ── blob v3 decoding: the collector's output, read the way the server's parser reads it ──
// `+` records are returned as the 16-slot body (fields_of() indexes them exactly as it indexed
// the v2 tail records), one string per row across every section.
std::vector<std::string> plus_records(const std::string& blob) {
    std::vector<std::string> out;
    for (const auto& rec : records_of(blob)) {
        if (rec.size() > 2 && rec[0] == '+' && rec[1] == '\x1f')
            out.push_back(rec.substr(2));
    }
    return out;
}

struct V3Sec {
    std::string facet, status, base, token, expect;
    std::string duration_ms, bytes_read;
    std::vector<std::string> adds; // `+` bodies, see plus_records
    std::vector<std::string> dels; // `-` row hashes
    std::vector<std::string> comps; // `comp` bodies (the 8 fields after the tag)
};

std::vector<V3Sec> sections_of(const std::string& blob) {
    std::vector<V3Sec> out;
    REQUIRE(blob.starts_with(std::string(yuzu::agent::kV3Header)));
    for (const auto& rec : records_of(blob.substr(yuzu::agent::kV3Header.size()))) {
        if (rec.empty())
            continue;
        const auto f = fields_of(rec);
        if (f[0] == "S") {
            REQUIRE(f.size() == 8);
            out.push_back({f[1], f[2], f[3], f[4], f[7], f[5], f[6], {}, {}, {}});
        } else if (f[0] == "+") {
            REQUIRE_FALSE(out.empty());
            out.back().adds.push_back(rec.substr(2));
        } else if (f[0] == "-") {
            REQUIRE_FALSE(out.empty());
            out.back().dels.push_back(f[1]);
        } else if (f[0] == "comp") {
            REQUIRE_FALSE(out.empty());
            out.back().comps.push_back(rec.substr(5));
        }
    }
    return out;
}

// The rows of a section as agent entries, read back from the `+` bodies.
std::vector<SwEntry> entries_of(const V3Sec& sec) {
    std::vector<SwEntry> out;
    for (const auto& body : sec.adds) {
        const auto f = fields_of(body);
        REQUIRE(f.size() == 16);
        SwEntry e;
        e.name = f[0];
        e.version = f[1];
        e.publisher = f[2];
        e.install_date = f[3];
        e.kind = f[4];
        e.ecosystem = f[5];
        e.epoch = f[6];
        e.release = f[7];
        e.arch = f[8];
        e.signature_status = f[9];
        e.distro_id = f[10];
        e.distro_version = f[11];
        e.install_location = f[12];
        e.attributes = f[13];
        e.package_id = f[14];
        e.source = f[15];
        out.push_back(std::move(e));
    }
    return out;
}

const V3Sec* find_sec(const std::vector<V3Sec>& secs, std::string_view facet) {
    for (const auto& s : secs) {
        if (s.facet == facet)
            return &s;
    }
    return nullptr;
}

// --- fake in-process plugins: canned output per action, test-set rc ---
struct FakeOut {
    // Dispatches of any action of this fake plugin (bumped on the worker thread).
    std::atomic<int> calls{0};
    // Actions that declare NO typed result (their completeness reads UNKNOWN). Every real plugin
    // declares OK/FULL on a clean pass, so a fake does too unless it opts out here.
    std::set<std::string> undeclared;
    std::map<std::string, std::string> out;
    std::map<std::string, std::string> overflow; // optional 2nd write, after `out`
    std::map<std::string, int> rc;
    // Typed result status a fake plugin declares for an action (applied in fake_execute).
    std::map<std::string, std::tuple<YuzuResultStatus, YuzuResultCompleteness, std::string>>
        result_status;
};
FakeOut g_fake[7]; // 0 installed_apps, 1 pkg_inventory, 2 windows_optional_features, 3 msi_packages,
                   // 4 runtimes, 5 middleware and 6 hardware (the last two are not in all_plugins())

template <int I>
int fake_execute(YuzuCommandContext* ctx, const char* action, const YuzuParam* /*params*/,
                 std::size_t /*param_count*/) {
    ++g_fake[I].calls;
    const auto it = g_fake[I].out.find(action);
    if (it != g_fake[I].out.end())
        yuzu_ctx_write_output(ctx, it->second.c_str());
    const auto more = g_fake[I].overflow.find(action);
    if (more != g_fake[I].overflow.end())
        yuzu_ctx_write_output(ctx, more->second.c_str());
    const auto rs = g_fake[I].result_status.find(action);
    if (rs != g_fake[I].result_status.end())
        yuzu_ctx_set_result_status(ctx, std::get<0>(rs->second), std::get<1>(rs->second),
                                   std::get<2>(rs->second).c_str());
    else if (!g_fake[I].undeclared.contains(action))
        yuzu_ctx_set_result_status(ctx, YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL, "");
    const auto rc = g_fake[I].rc.find(action);
    return rc == g_fake[I].rc.end() ? 0 : rc->second;
}

const char* const kFakeIaActions[] = {"list_inventory", nullptr};
const char* const kFakePkgActions[] = {"managers", "packages", "store_packages", nullptr};
const char* const kFakeWofActions[] = {"list", nullptr};
const char* const kFakeMsiActions[] = {"list_inventory", nullptr};
const char* const kFakeRtActions[] = {"python", "dotnet", "jvm", nullptr};
const char* const kFakeMiddlewareActions[] = {"ibm_mq", nullptr};
const char* const kFakeHwActions[] = {"drivers_inventory", nullptr};

#define YUZU_FAKE_DESC(var, plugin_name, actions, idx)                                            \
    const YuzuPluginDescriptor var = {YUZU_PLUGIN_ABI_VERSION, plugin_name, "1.0.0", "test fake", \
                                      actions,                 nullptr,     nullptr,  fake_execute<idx>, \
                                      nullptr}
YUZU_FAKE_DESC(kFakeIa, "installed_apps", kFakeIaActions, 0);
YUZU_FAKE_DESC(kFakePkg, "pkg_inventory", kFakePkgActions, 1);
YUZU_FAKE_DESC(kFakeWof, "windows_optional_features", kFakeWofActions, 2);
YUZU_FAKE_DESC(kFakeMsi, "msi_packages", kFakeMsiActions, 3);
YUZU_FAKE_DESC(kFakeRt, "runtimes", kFakeRtActions, 4);
YUZU_FAKE_DESC(kFakeMiddleware, "middleware", kFakeMiddlewareActions, 5);
YUZU_FAKE_DESC(kFakeHw, "hardware", kFakeHwActions, 6);
#undef YUZU_FAKE_DESC

namespace {
// The one coverage row of a whole, single-pass components answer.
const std::string kCoverageWhole = "coverage|complete|slices=1|prior_gaps=0|consistency=single_pass";
} // namespace

// The components fake: ONE `sweep` answer, built from the request the way the plugin
// builds it (a status row for the sweep and one per requested kind, then the rows of the requested
// kinds), and a record of what the sync asked.
struct FakeComponent {
    struct Kind {
        yuzu::shared::StatusLevel level{yuzu::shared::StatusLevel::supported};
        std::string tokens;             // empty = `-`
        std::vector<std::string> rows;  // `comp|...` lines
    };
    std::atomic<int> calls{0};
    std::vector<std::string> actions;   // every action dispatched
    std::vector<std::string> kinds;     // the `kinds` parameter of every call ("" when absent)
    std::map<std::string, Kind> by_kind; // java python node native
    // The sliced pass: the n-th call answers script[n] verbatim (constrained = a slice that goes on or a refusal,
    // else a pass that is over); a call past the script falls to the fixture rows. `cursors` is the `cursor`
    // parameter of every call ("" when absent); `on_call` runs at the start of each, for a fake clock.
    struct Scripted {
        std::string text;
        bool constrained;
    };
    std::vector<Scripted> script;
    std::vector<std::string> cursors;
    std::vector<std::vector<std::string>> param_keys; // the parameter names of every call, in order
    std::function<void()> on_call;
    std::string sweep_tokens;           // non-empty: the sweep row is constrained with it
    std::vector<std::string> stray;     // rows appended whatever was requested
    std::optional<std::string> raw;     // the answer verbatim (a fixture that is not the grammar)
    int rc{0};
    // The typed result: derived from the rows unless set (`declared` false = never reported).
    bool declared{true};
    std::optional<std::tuple<YuzuResultStatus, YuzuResultCompleteness, std::string>> typed;

    void reset() {
        calls = 0;
        actions.clear();
        kinds.clear();
        by_kind.clear();
        script.clear();
        cursors.clear();
        param_keys.clear();
        on_call = nullptr;
        for (const char* k : {"java", "python", "node", "native"})
            by_kind[k] = {};
        sweep_tokens.clear();
        stray.clear();
        raw.reset();
        rc = 0;
        declared = true;
        typed.reset();
    }
};
FakeComponent g_comp;

constexpr std::pair<const char*, const char*> kCompKinds[] = {
    {"java", "java"}, {"python", "python"}, {"node", "node"}, {"native", "native"}};

int fake_component_execute(YuzuCommandContext* ctx, const char* action, const YuzuParam* params,
                           std::size_t param_count) {
    const auto nth = static_cast<std::size_t>(g_comp.calls++);
    g_comp.actions.emplace_back(action);
    bool asked = false;
    std::string kinds;
    std::string cursor;
    for (std::size_t i = 0; i < param_count; ++i) {
        if (std::string_view{params[i].key} == "kinds") {
            asked = true;
            kinds = params[i].value;
        } else if (std::string_view{params[i].key} == "cursor") {
            cursor = params[i].value;
        }
    }
    g_comp.kinds.push_back(kinds);
    g_comp.cursors.push_back(cursor);
    g_comp.param_keys.emplace_back();
    for (std::size_t i = 0; i < param_count; ++i)
        g_comp.param_keys.back().emplace_back(params[i].key);
    if (g_comp.on_call)
        g_comp.on_call();
    if (nth < g_comp.script.size()) {
        const auto& step = g_comp.script[nth];
        yuzu_ctx_write_output(ctx, step.text.c_str());
        yuzu_ctx_set_result_status(ctx, step.constrained ? YUZU_RESULT_STATUS_CONSTRAINED : YUZU_RESULT_STATUS_OK,
                                   step.constrained ? YUZU_RESULT_COMPLETENESS_PARTIAL : YUZU_RESULT_COMPLETENESS_FULL,
                                   step.constrained ? "linux:components:x" : "");
        return g_comp.rc;
    }
    using yuzu::shared::StatusLevel;
    std::string out;
    bool any_leg = false;
    bool constrained = !g_comp.sweep_tokens.empty();
    std::string rows;
    std::string statuses;
    for (const auto& [kind, act] : kCompKinds) {
        if (asked && ("," + kinds + ",").find("," + std::string(kind) + ",") == std::string::npos)
            continue;
        const auto& k = g_comp.by_kind[kind];
        statuses += yuzu::shared::format_status_row(act, k.level, k.tokens) + "\n";
        any_leg = any_leg || k.level != StatusLevel::unsupported;
        constrained = constrained || k.level == StatusLevel::constrained;
        for (const auto& r : k.rows)
            rows += r + "\n";
    }
    out = g_comp.raw ? *g_comp.raw
                     : yuzu::shared::format_status_row(
                           "sweep",
                           g_comp.sweep_tokens.empty() ? StatusLevel::supported
                                                       : StatusLevel::constrained,
                           g_comp.sweep_tokens) +
                           "\n" + statuses + rows + kCoverageWhole + "\n";
    for (const auto& r : g_comp.stray)
        out += r + "\n";
    yuzu_ctx_write_output(ctx, out.c_str());
    if (g_comp.typed)
        yuzu_ctx_set_result_status(ctx, std::get<0>(*g_comp.typed), std::get<1>(*g_comp.typed),
                                   std::get<2>(*g_comp.typed).c_str());
    else if (g_comp.declared && !any_leg)
        yuzu_ctx_set_result_status(ctx, YUZU_RESULT_STATUS_UNAVAILABLE, YUZU_RESULT_COMPLETENESS_UNKNOWN,
                                   "linux:planned");
    else if (g_comp.declared && constrained)
        yuzu_ctx_set_result_status(ctx, YUZU_RESULT_STATUS_CONSTRAINED,
                                   YUZU_RESULT_COMPLETENESS_PARTIAL, "linux:components:x");
    else if (g_comp.declared)
        yuzu_ctx_set_result_status(ctx, YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL, "");
    return g_comp.rc;
}

const char* const kFakeComponentActions[] = {"java", "native", "python", "node", "sweep", nullptr};
const YuzuPluginDescriptor kFakeComponentDesc = {YUZU_PLUGIN_ABI_VERSION,
                                                 "components",
                                                 "1.0.0",
                                                 "test fake",
                                                 kFakeComponentActions,
                                                 nullptr,
                                                 nullptr,
                                                 fake_component_execute,
                                                 nullptr};

SyncPluginMap with_component(SyncPluginMap m) {
    m["components"] = &kFakeComponentDesc;
    return m;
}

SyncPluginMap all_plugins() {
    return {{"installed_apps", &kFakeIa},
            {"pkg_inventory", &kFakePkg},
            {"windows_optional_features", &kFakeWof},
            {"msi_packages", &kFakeMsi},
            {"runtimes", &kFakeRt}};
}

void reset_fakes() {
    for (auto& f : g_fake) {
        f.out.clear();
        f.overflow.clear();
        f.rc.clear();
        f.result_status.clear();
        f.undeclared.clear();
        f.calls = 0;
    }
    g_comp.reset();
    // runtimes.python, .dotnet and .jvm default to a clean empty read (the sample-shaped runs below
    // pin digests that carry none of their rows); the runtimes cases override them.
    for (const char* a : {"python", "dotnet", "jvm"})
        g_fake[4].out[a] =
            yuzu::shared::format_status_row(a, yuzu::shared::StatusLevel::supported, "") + "\n";
}

void fake_mac() {
    reset_fakes();
    g_fake[0].out["list_inventory"] =
        capture_section("installed_apps", "macos.txt", "list_inventory");
    g_fake[1].out["managers"] = capture_section("pkg_inventory", "macos.txt", "managers");
    g_fake[1].out["packages"] = capture_section("pkg_inventory", "macos.txt", "packages");
    g_fake[1].out["store_packages"] =
        capture_section("pkg_inventory", "macos.txt", "store_packages");
    g_fake[2].out["list"] = yuzu::wof::format_unsupported_row("list", "macos:dism:unsupported") + "\n";
    g_fake[3].out["list_inventory"] = msi::unsupported_status_row("macos:owned_by_installed_apps") + "\n";
}

void fake_windows() {
    reset_fakes();
    g_fake[0].out["list_inventory"] =
        capture_section("installed_apps", "windows.txt", "list_inventory");
    g_fake[1].out["managers"] =
        pkg::unsupported_status_row("managers", "windows:planned") + "\n";
    g_fake[1].out["packages"] =
        pkg::unsupported_status_row("packages", "windows:planned") + "\n";
    g_fake[1].out["store_packages"] =
        pkg::unsupported_status_row("store_packages", "windows:planned") + "\n";
    g_fake[2].out["list"] = capture_section("windows_optional_features", "windows.txt", "list");
    g_fake[3].out["list_inventory"] = capture_section("msi_packages", "windows.txt", "list_inventory");
}

// Number of MSI products in the committed Windows sample that the collector maps (a non-empty
// name), counted from the sample itself so a recapture does not break the pinned totals.
std::size_t msi_sample_mapped_rows() {
    return parse_msi_packages_list_inventory_output(
               capture_section("msi_packages", "windows.txt", "list_inventory"))
        .entries.size();
}

// The same for the installed_apps Windows sample.
std::size_t ia_sample_mapped_rows() {
    return parse_installed_apps_output(
               capture_section("installed_apps", "windows.txt", "list_inventory"))
        .size();
}

// One installed_software source wired the way the agent wires it, with a fake `__sync__` KV, a fake
// clock for the cooldown and its own single-flight state. Not movable: the accessors capture `this`.
struct Collector {
    std::map<std::string, std::string> kv;
    std::map<std::string, int> writes; // KV writes per key, over the life of this harness
    std::shared_ptr<CollectorWorkers> workers = std::make_shared<CollectorWorkers>();
    // The agent-owned collector switches (fleet settings); empty = every collector on.
    std::shared_ptr<yuzu::agent::CollectorEnabledSet> enabled =
        std::make_shared<yuzu::agent::CollectorEnabledSet>();
    std::chrono::steady_clock::time_point now =
        std::chrono::steady_clock::time_point{} + std::chrono::hours{1};
    bool stopping{false}; // what the source's stop question answers
    SyncSource src;

    explicit Collector(SyncPluginMap plugins, yuzu::agent::CollectorTuning tuning = {})
        : plugins_(std::move(plugins)) {
        reconnect(std::move(tuning));
    }
    Collector(const Collector&) = delete;
    Collector& operator=(const Collector&) = delete;

    // The next connection's source: the same plugins, KV and agent-owned workers, new tuning.
    // This is what a reconnect builds (the in-memory per-facet state is dropped, the KV and the
    // single-flight flags survive), so a test can change the time limit between passes.
    void reconnect(yuzu::agent::CollectorTuning tuning = {}) {
        tuning.clock = [this] { return now; };
        src = make_installed_software_source(
            plugins_,
            [this](const std::string& k) {
                const auto it = kv.find(k);
                return it == kv.end() ? std::string{} : it->second;
            },
            [this](const std::string& k, const std::string& v) {
                kv[k] = v;
                ++writes[k];
            },
            workers, [this] { return stopping; }, std::move(tuning), enabled);
    }

    std::optional<std::pair<std::string, std::string>> collect() { return src.collect(); }
    // The scheduler's clean (no tokens) or nacked acknowledgement of the last collect().
    void ack(const std::vector<std::string>& tokens = {}) { src.on_ack(tokens); }
    // One pass as the scheduler runs it: a forced send first calls on_force_full.
    std::optional<std::pair<std::string, std::string>> collect_forced() {
        src.on_force_full();
        return src.collect();
    }
    void pass_cooldown() { now += yuzu::agent::kPassCooldown + std::chrono::minutes{1}; }
    // The component facet's one section after its first-cycle hold, acknowledged: one more
    // collection past the cooldown, which carries that section and nothing else. For a case that
    // predates the facet and counts the sections of its later passes.
    void settle_components() {
        pass_cooldown();
        const auto got = collect();
        REQUIRE(got.has_value());
        const auto secs = sections_of(got->first);
        REQUIRE(secs.size() == 1); // the table facets are quiet on this pass
        CHECK(secs[0].facet == "components");
        ack();
    }

private:
    SyncPluginMap plugins_;
};

// The single-flight tests park a worker on a promise and abandon it at a REAL-clock limit: that
// leg is the contract and stays short. A pass that must COMPLETE (every fake answers at once) is
// run after a reconnect under this limit instead, so a scheduling stall on a loaded runner cannot
// turn an instant answer into a false `timeout`.
yuzu::agent::CollectorTuning must_complete_tuning() {
    yuzu::agent::CollectorTuning t;
    t.time_limit = std::chrono::seconds{2};
    return t;
}

// A first collection from a fresh source: every facet is a first contact.
std::optional<std::pair<std::string, std::string>> collect_with(SyncPluginMap plugins) {
    Collector c(std::move(plugins));
    return c.collect();
}

// The section a one-shot collection wrote for `facet`, or nullopt when it wrote none.
std::optional<V3Sec> section_of(const SyncPluginMap& plugins, std::string_view facet) {
    const auto got = collect_with(plugins);
    if (!got)
        return std::nullopt;
    const auto secs = sections_of(got->first);
    const V3Sec* s = find_sec(secs, facet);
    return s ? std::optional<V3Sec>(*s) : std::nullopt;
}

std::string supported_status(std::string_view action) {
    return yuzu::shared::format_status_row(action, yuzu::shared::StatusLevel::supported, "");
}

// `n` machine-scope `inv|name|version|` rows; names are padded with 'x' to `name_width`.
std::string inv_lines(std::size_t n, std::size_t name_width = 0) {
    std::string out;
    for (std::size_t i = 0; i < n; ++i) {
        std::string name = "n" + std::to_string(i);
        if (name.size() < name_width)
            name.append(name_width - name.size(), 'x');
        out += "inv|" + name + "|1|\n";
    }
    return out;
}

// A ceiling on canonical bytes/record for the real-capture runs; the measured
// figures (logged below) are what the cap comments in the .cpp quote.
constexpr double kMaxBytesPerRecord = 200.0;

void check_blob_size(const std::string& blob, std::size_t records) {
    const double per = static_cast<double>(blob.size()) / static_cast<double>(records);
    INFO("canonical blob " << blob.size() << " B / " << records << " records = " << per
                           << " B/record");
    CHECK(blob.size() < 3u * 1024 * 1024);
    CHECK(per <= kMaxBytesPerRecord);
}
} // namespace

TEST_CASE("pkg_inventory packages adapter: real macOS capture", "[sync][parse][adapter]") {
    const auto r = parse_pkg_inventory_packages_output(
        capture_section("pkg_inventory", "macos.txt", "packages"));
    REQUIRE(r.status == Status::ok);
    REQUIRE(r.entries.size() == 69);
    CHECK(r.entries[0].name == "actionlint");
    CHECK(r.entries[0].version == "1.7.12");
    CHECK(r.entries[0].kind == "pkg");
    CHECK(r.entries[0].ecosystem == "brew");
    for (const auto& e : r.entries) {
        CHECK((e.kind == "pkg" || e.kind == "app"));
        CHECK(e.ecosystem == "brew");
        CHECK(e.source.empty()); // the collector stamps source
        // the capture is of the machine prefix, so every row fills install_location from it
        CHECK(e.install_location == "/opt/homebrew");
        CHECK(yuzu::shared::is_iso_date(e.install_date)); // the UTC day of the receipt's install time
    }
}

TEST_CASE("pkg_inventory packages adapter maps casks to kind app", "[sync][parse][adapter]") {
    const auto r = parse_pkg_inventory_packages_output(
        nl({supported_status("packages"),
            pkg::format_package_row("wget", "1.24", pkg::PackageKind::formula),
            pkg::format_package_row("firefox", "130.0", pkg::PackageKind::cask)}));
    REQUIRE(r.status == Status::ok);
    REQUIRE(r.entries.size() == 2);
    CHECK(r.entries[0].kind == "pkg");
    CHECK(r.entries[1].kind == "app");
}

TEST_CASE("pkg_inventory packages adapter: an eleven-field machine row fills install_date and "
          "install_location only",
          "[sync][parse][adapter]") {
    const pkg::BrewReceipt receipt{"1767225600", "homebrew/core", "true"};
    const auto r = parse_pkg_inventory_packages_output(nl(
        {supported_status("packages"),
         pkg::format_homebrew_package_row("wget", "1.24", pkg::PackageKind::formula, receipt,
                                          pkg::BrewScope::machine, "", "/opt/homebrew"),
         pkg::format_homebrew_package_row("firefox", "130.0", pkg::PackageKind::cask, {},
                                          pkg::BrewScope::machine, "", "/usr/local")}));
    REQUIRE(r.status == Status::ok);
    REQUIRE(r.entries.size() == 2);
    CHECK(r.entries[0].name == "wget");
    CHECK(r.entries[0].kind == "pkg");
    CHECK(r.entries[0].ecosystem == "brew");
    CHECK(r.entries[0].install_date == "2026-01-01");
    CHECK(r.entries[0].install_location == "/opt/homebrew");
    // tap and installed_on_request have no column: nothing else carries them
    CHECK(r.entries[0].publisher.empty());
    CHECK(r.entries[0].source.empty());
    CHECK(r.entries[1].kind == "app");
    CHECK(r.entries[1].install_date.empty()); // `-` in the row: no receipt for a cask
    CHECK(r.entries[1].install_location == "/usr/local");
}

TEST_CASE("pkg_inventory packages adapter: a user-scope row is seen and never mapped",
          "[sync][parse][adapter]") {
    const pkg::BrewReceipt receipt{"1767225600", "homebrew/core", "true"};
    const auto r = parse_pkg_inventory_packages_output(nl(
        {supported_status("packages"),
         pkg::format_homebrew_package_row("mine", "1.0", pkg::PackageKind::formula, receipt,
                                          pkg::BrewScope::user, "jsmith", "~/homebrew"),
         "package|homebrew|odd|1.0|formula|-|-|-|team|-|/opt/homebrew", // an unknown scope token
         pkg::format_homebrew_package_row("shared", "2.0", pkg::PackageKind::formula, {},
                                          pkg::BrewScope::machine, "", "/opt/homebrew")}));
    REQUIRE(r.status == Status::ok);
    REQUIRE(r.entries.size() == 1);
    CHECK(r.entries[0].name == "shared");
}

TEST_CASE("pkg_inventory packages adapter: the writer blanks a user-looking prefix on a machine row",
          "[sync][parse][adapter]") {
    for (const char* prefix : {"~/homebrew", "/Users/x/homebrew"}) {
        INFO("prefix: " << prefix);
        const auto r = parse_pkg_inventory_packages_output(nl(
            {supported_status("packages"),
             pkg::format_homebrew_package_row("a", "1", pkg::PackageKind::formula, {},
                                              pkg::BrewScope::machine, "", prefix)}));
        REQUIRE(r.entries.size() == 1);
        CHECK(yuzu::agent::v3_normal_form(r.entries[0]).install_location.empty());
    }
}

TEST_CASE("pkg_inventory packages adapter: a non-digit install time and a `-` prefix stay empty",
          "[sync][parse][adapter]") {
    const auto r = parse_pkg_inventory_packages_output(nl(
        {supported_status("packages"),
         "package|homebrew|a|1|formula|17x7225600|-|-|machine|-|-",
         "package|homebrew|b|1|formula|-|-|-|machine|-|-"}));
    REQUIRE(r.entries.size() == 2);
    for (const auto& e : r.entries) {
        CHECK(e.install_date.empty());
        CHECK(e.install_location.empty());
    }
}

TEST_CASE("pkg_inventory packages adapter: the old five-field shape maps as before and any other "
          "width is dropped, never truncated",
          "[sync][parse][adapter]") {
    const auto r = parse_pkg_inventory_packages_output(nl(
        {supported_status("packages"), "package|homebrew|old|1|formula",
         "package|chocolatey|choc|2|pkg",
         "package|homebrew|w6|1|formula|-",
         "package|homebrew|w7|1|formula|-|-",
         "package|homebrew|w8|1|formula|-|-|-",
         "package|homebrew|w9|1|formula|-|-|-|machine",
         "package|homebrew|w10|1|formula|-|-|-|machine|-",
         "package|homebrew|w12|1|formula|-|-|-|machine|-|/opt/homebrew|extra",
         "package|homebrew|w13|1|formula|-|-|-|machine|-|/opt/homebrew|extra|more"}));
    REQUIRE(r.status == Status::ok);
    REQUIRE(r.entries.size() == 2);
    CHECK(r.entries[0].name == "old");
    CHECK(r.entries[0].install_date.empty());
    CHECK(r.entries[0].install_location.empty());
    CHECK(r.entries[1].name == "choc");
    CHECK(r.entries[1].ecosystem == "chocolatey");
}

TEST_CASE("pkg_inventory managers adapter: one Homebrew presence row", "[sync][parse][adapter]") {
    const auto r = parse_pkg_inventory_managers_output(
        capture_section("pkg_inventory", "macos.txt", "managers"));
    REQUIRE(r.status == Status::ok);
    REQUIRE(r.entries.size() == 1);
    CHECK(r.entries[0].name == "homebrew");
    CHECK(r.entries[0].version.empty()); // "-" in the row
    CHECK(r.entries[0].kind == "app");
    CHECK(r.entries[0].ecosystem == "brew");
}

TEST_CASE("pkg_inventory managers adapter: presence semantics and Homebrew-only", "[sync][parse][adapter]") {
    const auto hb_row = [](const char* prefix) {
        return pkg::format_manager_row(pkg::Manager::homebrew, pkg::Presence::present, "", prefix,
                                       "-", "");
    };
    SECTION("two prefixes parse to two identical entries; the collector yields ONE record") {
        const std::string managers = nl({supported_status("managers"), hb_row("/opt/homebrew"),
                                         hb_row("/usr/local")});
        const auto r = parse_pkg_inventory_managers_output(managers);
        REQUIRE(r.status == Status::ok);
        REQUIRE(r.entries.size() == 2);
        CHECK(r.entries[0].name == r.entries[1].name);

        fake_mac();
        g_fake[1].out["managers"] = managers;
        g_fake[1].out["packages"] = supported_status("packages") + "\n";
        const auto got = collect_with(all_plugins());
        REQUIRE(got.has_value());
        std::size_t homebrew = 0;
        for (const auto& rec : plus_records(got->first))
            if (fields_of(rec)[0] == "homebrew")
                ++homebrew;
        CHECK(homebrew == 1);
    }
    SECTION("a non-homebrew manager is dropped") {
        const auto r = parse_pkg_inventory_managers_output(
            nl({supported_status("managers"),
                pkg::format_manager_row(pkg::Manager::dpkg, pkg::Presence::present, "1.22", "/",
                                        "-", "")}));
        CHECK(r.status == Status::ok);
        CHECK(r.entries.empty());
    }
    SECTION("an unavailable manager emits nothing") {
        const auto r = parse_pkg_inventory_managers_output(
            nl({supported_status("managers"),
                pkg::format_manager_row(pkg::Manager::homebrew, pkg::Presence::unavailable, "",
                                        "/usr/local", "-",
                                        "macos:homebrew_cellar:permission_denied")}));
        CHECK(r.status == Status::ok);
        CHECK(r.entries.empty());
    }
}

TEST_CASE("pkg_inventory adapters: status grammar", "[sync][parse][adapter]") {
    const std::string good_row = pkg::format_package_row("wget", "1.24", pkg::PackageKind::formula);

    SECTION("no status row") {
        CHECK(parse_pkg_inventory_packages_output(nl({good_row})).status ==
              Status::failed);
    }
    SECTION("constrained carries the reason") {
        const auto r = parse_pkg_inventory_packages_output(
            nl({yuzu::shared::format_status_row("packages", yuzu::shared::StatusLevel::constrained,
                                                "x"),
                good_row}));
        CHECK(r.status == Status::constrained); // no rows are ever taken from an incomplete read
        CHECK(r.entries.empty());
        CHECK(r.reason == "x");
    }
    SECTION("two status rows") {
        CHECK(parse_pkg_inventory_packages_output(
                  nl({supported_status("packages"), supported_status("packages"), good_row}))
                  .status == Status::failed);
    }
    SECTION("an unknown level") {
        CHECK(parse_pkg_inventory_packages_output(
                  nl({std::string("status|packages|") + "bogus" + "|-", good_row}))
                  .status == Status::failed);
    }
    SECTION("a malformed data row is dropped; status decides") {
        const auto r = parse_pkg_inventory_packages_output(
            nl({supported_status("packages"), good_row, "package|homebrew|onlythree"}));
        REQUIRE(r.status == Status::ok);
        CHECK(r.entries.size() == 1);
    }
    SECTION("a status row for the other action is not accepted") {
        CHECK(parse_pkg_inventory_packages_output(nl({supported_status("managers"), good_row}))
                  .status == Status::failed);
        CHECK(parse_pkg_inventory_managers_output(nl({supported_status("packages"), good_row}))
                  .status == Status::failed);
    }
    SECTION("empty input") {
        CHECK(parse_pkg_inventory_packages_output("").status == Status::failed);
        CHECK(parse_pkg_inventory_managers_output("").status == Status::failed);
    }
}

TEST_CASE("pkg_inventory adapters: the Linux sample (a toolchain container with no snapd or flatpak)",
          "[sync][parse][adapter]") {
    // managers: supported, with present dpkg/apt rows that map to nothing.
    const auto m = parse_pkg_inventory_managers_output(
        capture_section("pkg_inventory", "linux.txt", "managers"));
    CHECK(m.status == Status::ok);
    CHECK(m.entries.empty());
    // packages: unsupported by design (installed_apps owns the Linux roster).
    const auto p = parse_pkg_inventory_packages_output(
        capture_section("pkg_inventory", "linux.txt", "packages"));
    CHECK(p.status == Status::unsupported);
    CHECK(p.entries.empty());
    // store_packages: supported, zero rows (the container has neither snapd nor flatpak).
    const auto s = parse_pkg_inventory_store_packages_output(
        capture_section("pkg_inventory", "linux.txt", "store_packages"));
    CHECK(s.status == Status::ok);
    CHECK(s.entries.empty());
}

namespace {
// Capture values (tests/unit/fixtures/wave10/pkg_inventory/linux/provenance.txt) through the
// real row emitter.
const char* const kCalcCommit = "00516a24d410ad62ed3e955fa5deb5af221ab6b181ed5549103f3670d10d2fca";

std::string snap_store_row(std::string_view id, std::string_view version, std::string_view kind,
                           std::string_view rev, pkg::StoreState state = pkg::StoreState::active) {
    return pkg::format_store_row(pkg::Store::snap, id, version, kind, rev, "", "", state);
}
std::string flatpak_store_row(std::string_view id, std::string_view kind, std::string_view commit,
                              pkg::StoreState state = pkg::StoreState::active) {
    return pkg::format_store_row(pkg::Store::flatpak, id, "", kind, commit, "x86_64", "stable", state);
}
} // namespace

TEST_CASE("pkg_inventory store_packages adapter: active rows map, the rest are seen but unmapped",
          "[sync][parse][adapter]") {
    const auto r = parse_pkg_inventory_store_packages_output(
        nl({supported_status("store_packages"), snap_store_row("btop", "1.4.7", "app", "1073"),
            snap_store_row("core24", "20260824", "base", "2124"),
            flatpak_store_row("org.gnome.Calculator", "app", kCalcCommit),
            flatpak_store_row("org.gnome.Platform", "runtime", kCalcCommit),
            // A degraded ACTIVE row (unreadable snap.yaml): still collected, version honest-empty.
            snap_store_row("jq", "", "unknown", "6"),
            // Present on disk but not installed software.
            snap_store_row("oldsnap", "1.0", "app", "1", pkg::StoreState::inactive),
            snap_store_row("mystery", "1.0", "app", "1", pkg::StoreState::unknown),
            // Not nine tokens, and an unknown store token: dropped.
            "package|snap|short|1.0|app|1|-|active", "package|apt|x|1.0|app|1|-|-|active"}));
    REQUIRE(r.status == Status::ok);
    REQUIRE(r.entries.size() == 5);
    CHECK(r.reason.empty());

    CHECK(r.entries[0].name == "btop");
    CHECK(r.entries[0].version == "1.4.7");
    CHECK(r.entries[0].release == "1073");
    CHECK(r.entries[0].kind == "app");
    CHECK(r.entries[0].ecosystem == "snap");
    CHECK(r.entries[0].arch.empty());
    CHECK(r.entries[1].kind == "pkg"); // base, not app
    CHECK(r.entries[1].version == "20260824");

    CHECK(r.entries[2].name == "org.gnome.Calculator");
    CHECK(r.entries[2].ecosystem == "flatpak");
    CHECK(r.entries[2].kind == "app");
    CHECK(r.entries[2].version.empty()); // the branch is a ref, not a version
    CHECK(r.entries[2].release == kCalcCommit);
    CHECK(r.entries[2].arch == "x86_64");
    CHECK(r.entries[3].kind == "pkg"); // a runtime

    CHECK(r.entries[4].name == "jq");
    CHECK(r.entries[4].version.empty());
    CHECK(r.entries[4].kind == "pkg");
    CHECK(r.entries[4].release == "6");
    for (const auto& e : r.entries) CHECK(e.source.empty()); // the collector stamps source
}

TEST_CASE("pkg_inventory store_packages adapter: an over-wide row is dropped, never truncated",
          "[sync][parse][adapter]") {
    // MUTATION: split_tokens(line, 9) truncates a 10-token row to a valid nine-token one and
    // maps it with its extra column silently lost.
    const std::string good = snap_store_row("btop", "1.4.7", "app", "1073");
    for (const std::string extra : {"|x", "|x|y"}) {
        const auto r = parse_pkg_inventory_store_packages_output(
            nl({supported_status("store_packages"), good + extra}));
        CHECK(r.status == Status::ok);
        CHECK(r.entries.empty());
    }
    const auto ok = parse_pkg_inventory_store_packages_output(
        nl({supported_status("store_packages"), good}));
    CHECK(ok.entries.size() == 1);
}

TEST_CASE("pkg_inventory store_packages adapter: status grammar", "[sync][parse][adapter]") {
    const std::string row = snap_store_row("btop", "1.4.7", "app", "1073");
    SECTION("constrained contributes no rows (a partial roster is never reported)") {
        const auto r = parse_pkg_inventory_store_packages_output(
            nl({yuzu::shared::format_status_row("store_packages",
                                                yuzu::shared::StatusLevel::constrained,
                                                "linux:flatpak_app:permission_denied"),
                row}));
        CHECK(r.status == Status::constrained);
        CHECK(r.entries.empty());
        CHECK(r.reason == "linux:flatpak_app:permission_denied");
    }
    SECTION("unsupported") {
        const auto r = parse_pkg_inventory_store_packages_output(
            nl({pkg::unsupported_status_row("store_packages", "macos:owned_by_installed_apps")}));
        CHECK(r.status == Status::unsupported);
        CHECK(r.entries.empty());
    }
    SECTION("a status row for another action, no status row, empty input") {
        CHECK(parse_pkg_inventory_store_packages_output(nl({supported_status("packages"), row}))
                  .status == Status::failed);
        CHECK(parse_pkg_inventory_store_packages_output(nl({row})).status ==
              Status::failed);
        CHECK(parse_pkg_inventory_store_packages_output("").status == Status::failed);
    }
    SECTION("supported with zero rows is a legitimate answer") {
        const auto r = parse_pkg_inventory_store_packages_output(
            nl({supported_status("store_packages")}));
        CHECK(r.status == Status::ok);
        CHECK(r.entries.empty());
    }
}

TEST_CASE("pkg_inventory managers adapter: a constrained answer contributes no rows, whatever it names",
          "[sync][parse][adapter]") {
    // The old policy kept a constrained answer's rows when a present manager row was seen. A
    // degraded read is now a status-only section with the tokens (R23: the server keeps the facet's
    // rows and shows them unconfirmed), so a present row beside a constrained status is not used.
    const std::string token = "linux:apt_sources_d:permission_denied";
    const auto constrained =
        yuzu::shared::format_status_row("managers", yuzu::shared::StatusLevel::constrained, token);
    SECTION("a mapped present row beside a constrained status") {
        const auto r = parse_pkg_inventory_managers_output(
            nl({constrained, pkg::format_manager_row(pkg::Manager::homebrew,
                                                     pkg::Presence::present, "", "/opt/homebrew",
                                                     "-", "")}));
        CHECK(r.status == Status::constrained);
        CHECK(r.entries.empty());
        CHECK(r.reason == token);
    }
    SECTION("an unmapped present row, or none at all") {
        const auto r = parse_pkg_inventory_managers_output(
            nl({constrained, pkg::format_manager_row(pkg::Manager::dpkg, pkg::Presence::present, "",
                                                     "", "-", "")}));
        CHECK(r.status == Status::constrained);
        CHECK(parse_pkg_inventory_managers_output(nl({constrained})).status ==
              Status::constrained);
    }
}

TEST_CASE("collector: a formula under both Homebrew machine prefixes is two records, one per "
          "install_location",
          "[sync][collector]") {
    fake_mac();
    // Same id, version, kind and receipt under both prefixes: install_location is the only field
    // that differs, and the writer de-duplicates on the whole record, so both must survive.
    const pkg::BrewReceipt receipt{"1767225600", "homebrew/core", "true"};
    g_fake[1].out["packages"] = nl(
        {supported_status("packages"),
         pkg::format_homebrew_package_row("wget", "1.24", pkg::PackageKind::formula, receipt,
                                          pkg::BrewScope::machine, "", "/opt/homebrew"),
         pkg::format_homebrew_package_row("wget", "1.24", pkg::PackageKind::formula, receipt,
                                          pkg::BrewScope::machine, "", "/usr/local")});
    const auto sec = section_of(all_plugins(), "pkg_inventory.packages");
    REQUIRE(sec.has_value());
    const auto entries = entries_of(*sec);
    REQUIRE(entries.size() == 2);
    std::vector<std::string> locations;
    for (const auto& e : entries) {
        CHECK(e.name == "wget");
        CHECK(e.source == "pkg_inventory.packages");
        locations.push_back(e.install_location);
    }
    std::sort(locations.begin(), locations.end());
    CHECK(locations == std::vector<std::string>{"/opt/homebrew", "/usr/local"});
}

TEST_CASE("collector: Linux store_packages rows are collected, and a degraded row does not constrain the facet",
          "[sync][collector]") {
    fake_mac();
    // A Linux-shaped pkg_inventory answer layered on the Mac fakes: supported status, active
    // capture-valued rows, PLUS one degraded ACTIVE row (version `-`, kind unknown) under a
    // SUPPORTED status. MUTATION: a status token on the degraded row makes the adapter fail it
    // and reports the whole facet constrained.
    g_fake[1].out["store_packages"] =
        nl({supported_status("store_packages"), snap_store_row("btop", "1.4.7", "app", "1073"),
            snap_store_row("jq", "", "unknown", "6"),
            flatpak_store_row("org.gnome.Calculator", "app", kCalcCommit)});
    const auto got = collect_with(all_plugins());
    REQUIRE(got.has_value());
    const auto recs = plus_records(got->first);
    CHECK(recs.size() == 419 + 69 + 1 + 3);
    std::map<std::string, std::string> eco_by_name;
    std::size_t store = 0;
    for (const auto& rec : recs) {
        const auto f = fields_of(rec);
        REQUIRE(f.size() == 16);
        if (f[15] != "pkg_inventory.store_packages") continue;
        ++store;
        eco_by_name[f[0]] = f[5];
    }
    CHECK(store == 3);
    CHECK(eco_by_name["btop"] == "snap");
    CHECK(eco_by_name["jq"] == "snap");
    CHECK(eco_by_name["org.gnome.Calculator"] == "flatpak");

    // A constrained store_packages answer (an incomplete LIST) is a status-only section: no rows
    // from it, so nothing is deleted, and every other facet is unaffected.
    g_fake[1].out["store_packages"] = nl(
        {yuzu::shared::format_status_row("store_packages", yuzu::shared::StatusLevel::constrained,
                                         "linux:snapd_snaps:permission_denied"),
         snap_store_row("btop", "1.4.7", "app", "1073")});
    const auto degraded = collect_with(all_plugins());
    REQUIRE(degraded.has_value());
    const auto secs = sections_of(degraded->first);
    const V3Sec* st = find_sec(secs, "pkg_inventory.store_packages");
    REQUIRE(st != nullptr);
    CHECK(st->status == "constrained");
    CHECK(st->token == "linux:snapd_snaps:permission_denied");
    CHECK(st->adds.empty());
    CHECK(find_sec(secs, "installed_apps.list_inventory")->status == "full");
}

TEST_CASE("windows_optional_features adapter: real capture keeps every feature with its state",
          "[sync][parse][adapter]") {
    const auto r = parse_windows_optional_features_output(
        capture_section("windows_optional_features", "windows.txt", "list"));
    REQUIRE(r.status == Status::ok);
    REQUIRE(r.entries.size() == 137);
    std::size_t enabled = 0;
    std::size_t disabled = 0;
    std::map<std::string, std::string> state;
    for (const auto& e : r.entries) {
        CHECK(e.kind == "feat");
        CHECK(e.ecosystem == "optional_feature");
        CHECK(e.publisher == "Microsoft"); // constant vendor: DISM features are Windows components
        state[e.name] = e.version;
        enabled += e.version == "enabled";
        disabled += e.version == "disabled";
    }
    CHECK(enabled == 17);
    CHECK(disabled == 120);
    CHECK(state["NetFx3"] == "enabled");
    CHECK(state["VirtualMachinePlatform"] == "enabled");
    CHECK(state["TelnetClient"] == "disabled");

    // The restart flag is dropped; a pending state keeps its token.
    const auto p = parse_windows_optional_features_output(
        yuzu::wof::format_feature_row("X", yuzu::wof::FeatureState::install_pending, true) + "\n");
    REQUIRE(p.status == Status::ok);
    REQUIRE(p.entries.size() == 1);
    CHECK(p.entries[0].version == "pending_enable");
}

TEST_CASE("windows_optional_features adapter: sentinels and empty input", "[sync][parse][adapter]") {
    CHECK(parse_windows_optional_features_output(
              yuzu::wof::format_unsupported_row("list", "macos:dism:unsupported") + "\n")
              .status == Status::unsupported);
    const auto u = parse_windows_optional_features_output(
        yuzu::wof::format_unavailable_row("list", "windows:dism:busy") + "\n");
    CHECK(u.status == Status::failed);
    CHECK(u.reason == "windows:dism:busy");
    CHECK(parse_windows_optional_features_output("").status == Status::failed);

    // Only the disabled features: still a successful, non-empty answer.
    const std::string real = capture_section("windows_optional_features", "windows.txt", "list");
    std::istringstream in(real);
    std::string line;
    std::string only_disabled;
    while (std::getline(in, line))
        if (line.find("|disabled|") != std::string::npos)
            only_disabled += line + '\n';
    const auto d = parse_windows_optional_features_output(only_disabled);
    REQUIRE(d.status == Status::ok);
    CHECK(d.entries.size() == 120);
    for (const auto& e : d.entries)
        CHECK(e.version == "disabled");
}

TEST_CASE("new adapters clamp every field like parse_installed_apps_output",
          "[sync][parse][adapter]") {
    const std::string too_long(2000, 'v');

    SECTION("packages: 0x1F stripped from the name, version truncated") {
        const auto r = parse_pkg_inventory_packages_output(
            nl({supported_status("packages"),
                std::string("package|homebrew|wg\037et|") + too_long + "|formula"}));
        REQUIRE(r.status == Status::ok);
        REQUIRE(r.entries.size() == 1);
        CHECK(r.entries[0].name == "wget");
        CHECK(r.entries[0].version.size() == 1024);
    }
    SECTION("managers: over-length version truncated") {
        const auto r = parse_pkg_inventory_managers_output(
            nl({supported_status("managers"),
                "manager|homebrew|present|" + too_long + "|/opt/homebrew|-|-"}));
        REQUIRE(r.status == Status::ok);
        REQUIRE(r.entries.size() == 1);
        CHECK(r.entries[0].version.size() == 1024);
    }
    SECTION("msi: every field truncated, invalid UTF-8 in the name becomes U+FFFD") {
        const auto r = parse_msi_packages_list_inventory_output(
            nl({"status|list_inventory|supported|-",
                "inv|" + too_long + "|Caf\xe9|" + too_long + "|" + too_long}));
        REQUIRE(r.status == Status::ok);
        REQUIRE(r.entries.size() == 1);
        CHECK(r.entries[0].package_id.size() == 1024);
        CHECK(r.entries[0].name == std::string("Caf\xef\xbf\xbd"));
        CHECK(r.entries[0].version.size() == 1024);
        CHECK(r.entries[0].publisher.size() == 1024);
    }
    SECTION("optional features: invalid UTF-8 in the name becomes U+FFFD") {
        const auto r = parse_windows_optional_features_output(
            std::string("feature|Caf\xe9|enabled|0\n"));
        REQUIRE(r.status == Status::ok);
        REQUIRE(r.entries.size() == 1);
        CHECK(r.entries[0].name == std::string("Caf\xef\xbf\xbd"));
    }
}

// --- msi_packages.list_inventory ---

namespace {
// The machine-context (ctx 4) rows of the committed Kingsley capture, rendered by the REAL
// builder (msi::render), so the adapter is fed exactly what the plugin emits.
// products-system.txt columns: code|ctx|sid|name|version|publisher|location.
std::string msi_rendered_fixture(std::size_t* machine_rows = nullptr) {
    const fs::path p = fs::path(YUZU_TEST_FIXTURE_DIR) / "software-estate" / "msi_packages" /
                       "windows" / "products-system.txt";
    std::ifstream in(p);
    REQUIRE(in.is_open());
    msi::Inventory inv;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty() || line.front() == '#')
            continue;
        std::vector<std::string> f;
        std::size_t pos = 0;
        for (;;) {
            const auto bar = line.find('|', pos);
            if (bar == std::string::npos) {
                f.push_back(line.substr(pos));
                break;
            }
            f.push_back(line.substr(pos, bar - pos));
            pos = bar + 1;
        }
        REQUIRE(f.size() == 7);
        if (f[1] != "4")
            continue; // the per-user row (ctx 2) is never listed
        inv.products.push_back({f[0], f[3], f[4], f[5], {}});
    }
    if (machine_rows)
        *machine_rows = inv.products.size();
    std::string out;
    for (const auto& row : msi::render(inv))
        out += row + '\n';
    return out;
}
} // namespace

TEST_CASE("msi_packages adapter: maps the builder-rendered Kingsley capture",
          "[sync][parse][adapter][msi_packages]") {
    std::size_t n = 0;
    const auto r = parse_msi_packages_list_inventory_output(msi_rendered_fixture(&n));
    REQUIRE(r.status == Status::ok);
    REQUIRE(n == 118);
    REQUIRE(r.entries.size() == 118);
    CHECK(r.reason.empty());

    const auto& e = r.entries[0];
    CHECK(e.name == "Python Launcher");
    CHECK(e.version == "3.14.6150.0");
    CHECK(e.publisher == "Python Software Foundation");
    CHECK(e.kind == "pkg");
    CHECK(e.ecosystem == "msi");
    CHECK(e.package_id == "{0B1B5000-3C0E-41C0-83C4-4C914420AE93}");
    // a lower-case registered code is carried verbatim (no GUID case normalisation)
    CHECK(std::any_of(r.entries.begin(), r.entries.end(), [](const SwEntry& x) {
        return x.package_id == "{41120dd7-deb4-4bca-be34-265fc243d4f3}";
    }));
    CHECK(e.install_date.empty());
    CHECK(e.epoch.empty());
    CHECK(e.release.empty());
    CHECK(e.arch.empty());
    CHECK(e.signature_status.empty());
    CHECK(e.distro_id.empty());
    CHECK(e.distro_version.empty());
    CHECK(e.source.empty()); // the collector stamps source
    for (const auto& x : r.entries)
        CHECK(x.package_id != "{665A0435-D5D5-4A49-9DE0-FBC23C5425ED}");
    check_blob_size(yuzu::agent::write_v3_blob(
                        {yuzu::agent::plan_section("msi_packages.list_inventory", r.entries,
                                                   std::nullopt, false)})
                        .blob,
                    118);
}

TEST_CASE("msi_packages adapter: a pipe-bearing product survives the producer/collector round trip",
          "[sync][parse][adapter][msi_packages]") {
    // SYNTHETIC product (no captured name contains a pipe). MUTATION: a producer that escapes the
    // fields with safe_output_field emits `\|`, which the raw-pipe splitter sees as a 7-token row;
    // the adapter drops it and entries.size() == 1 fails.
    msi::Inventory inv;
    inv.products.push_back({"{11111111-2222-3333-4444-555555555555}", "Foo | Bar Agent", "1.0",
                            "Foo | Bar Ltd", {}});
    std::string out;
    for (const auto& row : msi::render(inv))
        out += row + '\n';
    const auto r = parse_msi_packages_list_inventory_output(out);
    REQUIRE(r.status == Status::ok);
    REQUIRE(r.entries.size() == 1);
    CHECK(r.entries[0].name == "Foo  Bar Agent");
    CHECK(r.entries[0].publisher == "Foo  Bar Ltd");
    CHECK(r.entries[0].package_id == "{11111111-2222-3333-4444-555555555555}");
}

TEST_CASE("msi_packages adapter: the real Windows sample", "[sync][parse][adapter][msi_packages]") {
    const auto r = parse_msi_packages_list_inventory_output(
        capture_section("msi_packages", "windows.txt", "list_inventory"));
    REQUIRE(r.status == Status::ok);
    REQUIRE_FALSE(r.entries.empty());
    for (const auto& e : r.entries) {
        CHECK(e.kind == "pkg");
        CHECK(e.ecosystem == "msi");
        REQUIRE(e.package_id.size() == 38);
        CHECK(e.package_id.front() == '{');
        CHECK(e.package_id.back() == '}');
        CHECK_FALSE(e.name.empty());
    }
}

TEST_CASE("msi_packages adapter: status grammar", "[sync][parse][adapter][msi_packages]") {
    const std::string row = "inv|{AAAAAAAA-0000-0000-0000-000000000001}|App|1.0|Pub";
    const auto status = [](std::string_view level, std::string_view tokens) {
        return "status|list_inventory|" + std::string{level} + "|" + std::string{tokens};
    };
    SECTION("constrained contributes no rows (a partial roster is never reported)") {
        const auto r = parse_msi_packages_list_inventory_output(
            nl({status("constrained", "windows:msi_enum:1610"), row}));
        CHECK(r.status == Status::constrained);
        CHECK(r.entries.empty());
        CHECK(r.reason == "windows:msi_enum:1610");
    }
    SECTION("unsupported on macOS and Linux") {
        for (const char* token : {"macos:owned_by_installed_apps", "linux:no_msi"}) {
            const auto r = parse_msi_packages_list_inventory_output(
                nl({status("unsupported", token)}));
            CHECK(r.status == Status::unsupported);
            CHECK(r.entries.empty());
        }
    }
    SECTION("no status row, another action's status row, empty input") {
        CHECK(parse_msi_packages_list_inventory_output(nl({row})).status ==
              Status::failed);
        CHECK(parse_msi_packages_list_inventory_output(nl({"status|packages|supported|-", row}))
                  .status == Status::failed);
        CHECK(parse_msi_packages_list_inventory_output("").status == Status::failed);
    }
    SECTION("supported with zero rows is a legitimate answer") {
        const auto r =
            parse_msi_packages_list_inventory_output(nl({status("supported", "-")}));
        CHECK(r.status == Status::ok);
        CHECK(r.entries.empty());
    }
    SECTION("two status rows fail") {
        CHECK(parse_msi_packages_list_inventory_output(
                  nl({status("supported", "-"), status("supported", "-")}))
                  .status == Status::failed);
    }
}

TEST_CASE("msi_packages adapter: row shape", "[sync][parse][adapter][msi_packages]") {
    const std::string ok_status = "status|list_inventory|supported|-";
    const std::string good = "inv|{AAAAAAAA-0000-0000-0000-000000000001}|App|1.0|Pub";
    SECTION("a 4-token and a 7-token inv row are dropped, never truncated or padded") {
        // MUTATION: split_tokens truncation to 6 would map the 7-token row.
        const auto r = parse_msi_packages_list_inventory_output(
            nl({ok_status, "inv|{AAAAAAAA-0000-0000-0000-000000000001}|App|1.0",
                good + "|{BBBBBBBB-0000-0000-0000-000000000002}|more",
                good + "|a|b|c|d|e"}));
        CHECK(r.status == Status::ok);
        CHECK(r.entries.empty());
    }
    SECTION("a 5-token row maps with no attributes") {
        const auto r = parse_msi_packages_list_inventory_output(nl({ok_status, good}));
        REQUIRE(r.entries.size() == 1);
        CHECK(r.entries[0].attributes.empty());
    }
    SECTION("a 6-token row with a braced GUID sets upgrade_code, upper-cased") {
        const auto r = parse_msi_packages_list_inventory_output(
            nl({ok_status, good + "|{12345678-90ab-cdef-1234-567890abcdef}",
                "inv|{AAAAAAAA-0000-0000-0000-000000000002}|App2|1.0|Pub|"
                "{12345678-90AB-CDEF-1234-567890ABCDEF}"}));
        REQUIRE(r.entries.size() == 2);
        CHECK(r.entries[0].attributes == "upgrade_code={12345678-90AB-CDEF-1234-567890ABCDEF}");
        CHECK(r.entries[1].attributes == "upgrade_code={12345678-90AB-CDEF-1234-567890ABCDEF}");
        // The attribute is part of the row the writer hashes.
        SwEntry bare = r.entries[0];
        bare.attributes.clear();
        CHECK(yuzu::agent::v3_row_hash(r.entries[0]) != yuzu::agent::v3_row_hash(bare));
    }
    SECTION("a 6th token that is empty or not a braced GUID keeps the row without attributes") {
        for (const char* tail : {"", "extra", "12345678-90AB-CDEF-1234-567890ABCDEF",
                                 "{12345678-90AB-CDEF-1234-567890ABCDE}",
                                 "{12345678-90AB-CDEF-1234-567890ABCDEG}",
                                 "{12345678-90AB-CDEF-1234-567890ABCDEF};x=1"}) {
            CAPTURE(tail);
            const auto r =
                parse_msi_packages_list_inventory_output(nl({ok_status, good + "|" + tail}));
            REQUIRE(r.entries.size() == 1);
            CHECK(r.entries[0].name == "App");
            CHECK(r.entries[0].attributes.empty());
        }
    }
    SECTION("an empty code is mapped with an empty package_id (the adapter invents no key)") {
        const auto r = parse_msi_packages_list_inventory_output(nl({ok_status, "inv||name|1|pub"}));
        REQUIRE(r.entries.size() == 1);
        CHECK(r.entries[0].package_id.empty());
    }
    SECTION("an empty name is seen but not mapped") {
        const auto r = parse_msi_packages_list_inventory_output(
            nl({ok_status, "inv|{AAAAAAAA-0000-0000-0000-000000000001}||1|pub"}));
        CHECK(r.status == Status::ok);
        CHECK(r.entries.empty());
    }
    SECTION("legacy list rows and product_codes rows are ignored") {
        const auto r = parse_msi_packages_list_inventory_output(
            nl({ok_status, "msi|{AAAAAAAA-0000-0000-0000-000000000001}|App|1.0|-",
                "product_code|{AAAAAAAA-0000-0000-0000-000000000001}|App", good}));
        REQUIRE(r.entries.size() == 1);
        CHECK(r.entries[0].name == "App");
    }
}

TEST_CASE("collector: msi_packages rows carry package_id and source, and a constrained answer is status-only",
          "[sync][collector][msi_packages]") {
    SECTION("Windows-shaped run: msi records carry package_id and source; slot 13 stays empty and slot 14 carries upgrade_code when the row has one") {
        fake_windows();
        const auto got = collect_with(all_plugins());
        REQUIRE(got.has_value());
        std::size_t msi_records = 0;
        std::size_t with_upgrade_code = 0;
        for (const auto& rec : plus_records(got->first)) {
            const auto f = fields_of(rec);
            REQUIRE(f.size() == 16);
            if (f[15] != "msi_packages.list_inventory")
                continue;
            ++msi_records;
            CHECK(f[4] == "pkg");
            CHECK(f[5] == "msi");
            CHECK(f[12].empty()); // install_location (reserved, #5186)
            // attributes: the capture's rows carry a 6th token (the UpgradeCode), a row without
            // one has none
            if (!f[13].empty()) {
                ++with_upgrade_code;
                CHECK(f[13].starts_with("upgrade_code={"));
                CHECK(f[13].size() == std::string_view{"upgrade_code="}.size() + 38);
            }
            CHECK(f[14].size() == 38); // {GUID}
        }
        CHECK(msi_records == msi_sample_mapped_rows());
        CHECK(msi_records > 0);
        CHECK(with_upgrade_code > 0);
    }
    SECTION("a constrained enumeration is a status-only section with the named reason") {
        fake_windows();
        g_fake[3].out["list_inventory"] =
            "status|list_inventory|constrained|windows:msi_enum:5\n"
            "inv|{AAAAAAAA-0000-0000-0000-000000000001}|App|1.0|Pub\n";
        const auto sec = section_of(all_plugins(), "msi_packages.list_inventory");
        REQUIRE(sec.has_value());
        CHECK(sec->status == "constrained");
        CHECK(sec->token == "windows:msi_enum:5");
        CHECK(sec->adds.empty());
        // ...and the other facets are untouched.
        const auto apps = section_of(all_plugins(), "installed_apps.list_inventory");
        REQUIRE(apps.has_value());
        CHECK(apps->status == "full");
    }
    SECTION("macOS: the unsupported answer is not_collected and contributes no rows") {
        fake_mac();
        const auto got = collect_with(all_plugins());
        REQUIRE(got.has_value());
        for (const auto& rec : plus_records(got->first))
            CHECK(fields_of(rec)[15] != "msi_packages.list_inventory");
        const auto sec = section_of(all_plugins(), "msi_packages.list_inventory");
        REQUIRE(sec.has_value());
        CHECK(sec->status == "not_collected");
        CHECK(sec->token == "unsupported");
    }
}

TEST_CASE("an msi entry's package_id participates in the section hash",
          "[sync][hash][msi_packages]") {
    SwEntry with_id;
    with_id.name = "CMake";
    with_id.version = "4.3.4";
    with_id.publisher = "Kitware";
    with_id.kind = "pkg";
    with_id.ecosystem = "msi";
    with_id.package_id = "{B7526150-1C45-45B5-932D-A4CF5A23403C}";
    with_id.source = "msi_packages.list_inventory";
    SwEntry without_id = with_id;
    without_id.package_id.clear();
    CHECK(yuzu::agent::v3_section_hash({with_id}) != yuzu::agent::v3_section_hash({without_id}));
    // Two products with the same name/version/publisher but different codes stay two rows.
    SwEntry other = with_id;
    other.package_id = "{B7526150-1C45-45B5-932D-A4CF5A23403D}";
    CHECK(yuzu::agent::v3_normalise_rows({with_id, other}).size() == 2);
}

TEST_CASE("collector: Mac-shaped run merges apps, brew packages and the presence row",
          "[sync][collector]") {
    fake_mac();
    const auto got = collect_with(all_plugins());
    REQUIRE(got.has_value());
    const auto recs = plus_records(got->first);
    CHECK(recs.size() == 419 + 69 + 1);
    const std::set<std::string> sources = {"installed_apps.list_inventory",
                                           "pkg_inventory.packages", "pkg_inventory.managers"};
    std::map<std::string, std::size_t> per_source;
    for (const auto& rec : recs) {
        const auto f = fields_of(rec);
        REQUIRE(f.size() == 16);
        CHECK(f[13].empty());
        CHECK(sources.count(f[15]) == 1);
        ++per_source[f[15]];
    }
    CHECK(per_source["installed_apps.list_inventory"] == 419);
    CHECK(per_source["pkg_inventory.packages"] == 69);
    CHECK(per_source["pkg_inventory.managers"] == 1);
    // The claimed report hash is the v3 hash over the facets the call holds: one full section each
    // (the unsupported ones are status-only and not held).
    const auto secs = sections_of(got->first);
    std::vector<std::pair<std::string, std::string>> held;
    for (const auto& sec : secs) {
        if (sec.status != "full")
            continue;
        held.emplace_back(sec.facet, yuzu::agent::v3_section_hash(entries_of(sec)));
    }
    CHECK(held.size() == 6); // apps, packages, managers and the three honest-empty runtimes facets
    CHECK(got->second == yuzu::agent::v3_report_hash(held));
    check_blob_size(got->first, recs.size());
}

TEST_CASE("collector: an absent plugin is reported not_collected, the others are collected",
          "[sync][collector]") {
    fake_mac();
    SyncPluginMap m = all_plugins();
    m.erase("pkg_inventory");
    m.erase("windows_optional_features");
    const auto got = collect_with(m);
    REQUIRE(got.has_value());
    const auto recs = plus_records(got->first);
    CHECK(recs.size() == 419);
    for (const auto& rec : recs)
        CHECK(fields_of(rec)[15] == "installed_apps.list_inventory");
    const auto secs = sections_of(got->first);
    for (const char* absent : {"pkg_inventory.managers", "pkg_inventory.packages",
                               "pkg_inventory.store_packages", "windows_optional_features.list",
                               "hardware.drivers_inventory"}) {
        const V3Sec* s = find_sec(secs, absent);
        REQUIRE(s != nullptr);
        CHECK(s->status == "not_collected");
        CHECK(s->token == "not_loaded");
    }
}

TEST_CASE("collector: installed_apps absent is its own not_collected section, not an idle source",
          "[sync][collector]") {
    // UP-IN6 used to idle the whole source because the other plugins' rows alone would have
    // replaced the stored inventory. A status-only section deletes nothing, so the other facets
    // are still reported.
    fake_mac();
    SyncPluginMap m = all_plugins();
    m.erase("installed_apps");
    const auto got = collect_with(m);
    REQUIRE(got.has_value());
    const auto secs = sections_of(got->first);
    const V3Sec* ia = find_sec(secs, "installed_apps.list_inventory");
    REQUIRE(ia != nullptr);
    CHECK(ia->status == "not_collected");
    CHECK(ia->token == "not_loaded");
    CHECK(find_sec(secs, "pkg_inventory.packages")->status == "full");
}

TEST_CASE("collector: a failing action is a status-only section, never a skipped report",
          "[sync][collector]") {
    const auto status_of = [](std::string_view facet) {
        const auto s = section_of(all_plugins(), facet);
        REQUIRE(s.has_value());
        return std::make_pair(s->status, s->token);
    };
    using P = std::pair<std::string, std::string>;
    SECTION("an action's non-zero rc") {
        fake_mac();
        g_fake[1].rc["packages"] = 1;
        CHECK(status_of("pkg_inventory.packages") == P{"constrained", "rc=1"});
        // every other facet is collected beside it
        CHECK(status_of("installed_apps.list_inventory").first == "full");
        CHECK(status_of("pkg_inventory.managers").first == "full");
    }
    SECTION("a constrained status row") {
        fake_mac();
        g_fake[1].out["packages"] =
            yuzu::shared::format_status_row("packages", yuzu::shared::StatusLevel::constrained,
                                            "macos:x") +
            "\n";
        CHECK(status_of("pkg_inventory.packages") == P{"constrained", "macos:x"});
    }
    SECTION("windows_optional_features unavailable") {
        fake_windows();
        g_fake[2].out["list"] =
            yuzu::wof::format_unavailable_row("list", "windows:dism:timeout") + "\n";
        CHECK(status_of("windows_optional_features.list") ==
              P{"constrained", "windows:dism:timeout"});
        CHECK(status_of("msi_packages.list_inventory").first == "full");
    }
    SECTION("installed_apps empty is no_rows, never a deleting full (UP-IN6)") {
        fake_mac();
        g_fake[0].out["list_inventory"] = "";
        CHECK(status_of("installed_apps.list_inventory") == P{"constrained", "no_rows"});
        CHECK(status_of("pkg_inventory.packages").first == "full");
    }
    SECTION("typed PARTIAL completeness, with the plugin's provenance as the token") {
        fake_mac();
        g_fake[1].result_status["packages"] = {YUZU_RESULT_STATUS_CONSTRAINED,
                                               YUZU_RESULT_COMPLETENESS_PARTIAL, "x"};
        CHECK(status_of("pkg_inventory.packages") == P{"constrained", "x"});
        g_fake[1].result_status["packages"] = {YUZU_RESULT_STATUS_CONSTRAINED,
                                               YUZU_RESULT_COMPLETENESS_PARTIAL, ""};
        CHECK(status_of("pkg_inventory.packages") == P{"constrained", "partial"});
    }
    SECTION("an undeclared completeness (the fakes declare nothing) is collected; only PARTIAL degrades") {
        fake_mac();
        CHECK(status_of("installed_apps.list_inventory").first == "full");
    }
    SECTION("a truncated capture (rc 0, over the capture cap)") {
        fake_mac();
        // A first write the adapter accepts, then one write past kInventoryCaptureCap
        // (3'670'016): the real capture path drops it and flags truncation, leaving a parseable
        // prefix, so only the collector's truncation check reports it.
        g_fake[1].out["packages"] = supported_status("packages") + "\n";
        g_fake[1].overflow["packages"] = std::string(3'700'000, 'x');
        CHECK(status_of("pkg_inventory.packages") == P{"constrained", "truncated"});
    }
    SECTION("an over-long reason is cut at the heartbeat bound in the section token") {
        fake_windows();
        g_fake[2].out["list"] =
            yuzu::wof::format_unavailable_row("list", std::string(100, 'x')) + "\n";
        const auto s = section_of(all_plugins(), "windows_optional_features.list");
        REQUIRE(s.has_value());
        CHECK(s->status == "constrained");
        CHECK(s->token.size() == 64);
    }
    SECTION("an unsupported answer is not_collected") {
        fake_windows();
        CHECK(status_of("pkg_inventory.managers") == P{"not_collected", "unsupported"});
    }
}

TEST_CASE("collector: successful-empty answers are honest-empty full sections",
          "[sync][collector]") {
    fake_mac();
    const auto full = collect_with(all_plugins());
    REQUIRE(full.has_value());

    SECTION("brew with no formulae and no managers: the apps stay and the empty facets retire their rows") {
        g_fake[1].out["packages"] = supported_status("packages") + "\n";
        g_fake[1].out["managers"] = supported_status("managers") + "\n";
        const auto got = collect_with(all_plugins());
        REQUIRE(got.has_value());
        const auto recs = plus_records(got->first);
        CHECK(recs.size() == 419);
        for (const auto& rec : recs)
            CHECK(fields_of(rec)[15] == "installed_apps.list_inventory");
        const auto secs = sections_of(got->first);
        // A zero-row FULL (not a status): the server retires the stored rows of the facet.
        for (const char* facet : {"pkg_inventory.packages", "pkg_inventory.managers"}) {
            const V3Sec* s = find_sec(secs, facet);
            REQUIRE(s != nullptr);
            CHECK(s->status == "full");
            CHECK(s->adds.empty());
        }
        CHECK(got->second != full->second);
    }
    SECTION("Windows: every feature is reported, enabled and disabled hash differently") {
        fake_windows();
        const auto got = collect_with(all_plugins());
        REQUIRE(got.has_value());
        const auto recs = plus_records(got->first);
        CHECK(recs.size() == ia_sample_mapped_rows() + 137 + msi_sample_mapped_rows());
        std::size_t disabled = 0;
        std::size_t enabled = 0;
        for (const auto& rec : recs) {
            const auto f = fields_of(rec);
            if (f[5] != "optional_feature")
                continue;
            CHECK(f[4] == "feat");
            CHECK(f[15] == "windows_optional_features.list");
            disabled += f[1] == "disabled";
            enabled += f[1] == "enabled";
        }
        CHECK(disabled == 120);
        CHECK(enabled == 17);
        check_blob_size(got->first, recs.size());

        SwEntry on;
        on.name = "F";
        on.version = "enabled";
        SwEntry off = on;
        off.version = "disabled";
        CHECK(yuzu::agent::v3_section_hash({on}) != yuzu::agent::v3_section_hash({off}));
    }
}

TEST_CASE("collector: Windows-shaped run with the real captures", "[sync][collector]") {
    fake_windows();
    g_fake[2].out["list"] = [] {
        std::string enabled_only;
        std::istringstream in(capture_section("windows_optional_features", "windows.txt", "list"));
        std::string line;
        while (std::getline(in, line))
            if (line.find("|enabled|") != std::string::npos)
                enabled_only += line + '\n';
        return enabled_only;
    }();
    const auto got = collect_with(all_plugins());
    REQUIRE(got.has_value());
    CHECK(plus_records(got->first).size() == ia_sample_mapped_rows() + 17 + msi_sample_mapped_rows());
}

TEST_CASE(
    "entry cap: the splitter reads one past kV3MaxRows; the collector reports oversize above it",
    "[sync][collector][cap]") {
    CHECK(parse_installed_apps_output(inv_lines(20001)).size() == 20001);

    reset_fakes();
    SyncPluginMap only_ia = {{"installed_apps", &kFakeIa}};
    const auto ia = [&] { return section_of(only_ia, "installed_apps.list_inventory"); };

    g_fake[0].out["list_inventory"] = inv_lines(20001);
    {
        const auto s = ia();
        REQUIRE(s.has_value());
        CHECK(s->status == "oversize");
        CHECK(s->token == "rows=20001");
        CHECK(s->adds.empty());
    }

    // 20000 rows of tiny names fit: a full section at the cap.
    g_fake[0].out["list_inventory"] = inv_lines(20000);
    {
        const auto s = ia();
        REQUIRE(s.has_value());
        CHECK(s->status == "full");
        CHECK(s->adds.size() == 20000);
    }

    // 20,001 RAW rows where one is an exact duplicate: the splitter stopped at the cap, so the
    // deduped count (20,000) must not launder a truncated read.
    g_fake[0].out["list_inventory"] = inv_lines(20000) + "inv|n0|1|\n";
    {
        const auto s = ia();
        REQUIRE(s.has_value());
        CHECK(s->status == "oversize");
        CHECK(s->token == "rows=20001");
    }

    // Byte budget: 12,000 x 200 B names is under it (the test proves its own premise)...
    const std::string under = inv_lines(12000, 200);
    {
        const auto rows = parse_installed_apps_output(under);
        const auto plan = yuzu::agent::plan_section("installed_apps.list_inventory", rows,
                                                    std::nullopt, false);
        CHECK(plan.full_bytes < yuzu::agent::kV3SectionByteBudget);
    }
    g_fake[0].out["list_inventory"] = under;
    {
        const auto s = ia();
        REQUIRE(s.has_value());
        CHECK(s->status == "full");
    }
    // ...and 16,000 of them is over it with the capture itself untruncated (a status-only
    // `oversize bytes=` section, never deferred, never split).
    const std::string over = inv_lines(16000, 200);
    CHECK(over.size() < 3'670'016); // kInventoryCaptureCap
    g_fake[0].out["list_inventory"] = over;
    {
        const auto s = ia();
        REQUIRE(s.has_value());
        CHECK(s->status == "oversize");
        CHECK(s->token.starts_with("bytes="));
        CHECK(s->adds.empty());
    }
}

// --- constrained managers, typed PARTIAL guard ---

namespace {
// Real emitters: a constrained managers status row carrying one present Homebrew row.
std::string constrained_managers_with_present_row() {
    return nl({yuzu::shared::format_status_row("managers", yuzu::shared::StatusLevel::constrained,
                                               "macos:homebrew_taps:permission_denied"),
               pkg::format_manager_row(pkg::Manager::homebrew, pkg::Presence::present, "",
                                       "/opt/homebrew", "-", "")});
}
} // namespace

TEST_CASE("collector: a constrained managers answer is status-only, even beside a present row",
          "[sync][collector]") {
    fake_mac();
    g_fake[1].out["managers"] = constrained_managers_with_present_row();
    const auto got = collect_with(all_plugins());
    REQUIRE(got.has_value());
    const auto secs = sections_of(got->first);
    const V3Sec* m = find_sec(secs, "pkg_inventory.managers");
    REQUIRE(m != nullptr);
    CHECK(m->status == "constrained");
    CHECK(m->token == "macos:homebrew_taps:permission_denied");
    CHECK(m->adds.empty());
    CHECK(plus_records(got->first).size() == 419 + 69); // no managers row
    // The facet is not held: it is absent from the claimed report hash.
    std::vector<std::pair<std::string, std::string>> held;
    for (const auto& sec : secs) {
        if (sec.status == "full")
            held.emplace_back(sec.facet, yuzu::agent::v3_section_hash(entries_of(sec)));
    }
    CHECK(got->second == yuzu::agent::v3_report_hash(held));
}

TEST_CASE("collector: typed completeness - FULL collects; UNKNOWN is constrained `unknown` and "
          "counted; PARTIAL does not collect; in-band unsupported wins",
          "[sync][collector]") {
    constexpr auto kPartial = YUZU_RESULT_COMPLETENESS_PARTIAL;
    const std::string kUnknownTotal = "sync.installed_software.completeness_unknown_total";
    SECTION("packages OK/FULL: collected") {
        fake_mac();
        g_fake[1].result_status["packages"] = {YUZU_RESULT_STATUS_OK,
                                               YUZU_RESULT_COMPLETENESS_FULL, ""};
        CHECK(section_of(all_plugins(), "pkg_inventory.packages")->status == "full");
    }
    SECTION("packages that declare nothing (UNKNOWN): status-only `unknown`, rows withheld, counted") {
        fake_mac();
        g_fake[1].undeclared.insert("packages");
        Collector c(all_plugins());
        const auto got = c.collect();
        REQUIRE(got.has_value());
        const auto secs = sections_of(got->first);
        const V3Sec* pk = find_sec(secs, "pkg_inventory.packages");
        REQUIRE(pk != nullptr);
        CHECK(pk->status == "constrained");
        CHECK(pk->token == "unknown");
        CHECK(pk->adds.empty());
        // ...alone: the sibling action of the same plugin, which did declare, is collected.
        CHECK(find_sec(secs, "pkg_inventory.managers")->status == "full");
        CHECK(c.kv.at(kUnknownTotal) == "1");
        // A pass inside the cooldown reuses the answer: the same observation is not counted twice.
        c.ack();
        REQUIRE(c.collect().has_value());
        CHECK(c.kv.at(kUnknownTotal) == "1");
        // A real re-dispatch that is UNKNOWN again counts again.
        c.pass_cooldown();
        REQUIRE(c.collect().has_value());
        CHECK(c.kv.at(kUnknownTotal) == "2");
    }
    SECTION("the persisted counter is reloaded by a rebuilt source and the heartbeat tag publishes it") {
        fake_mac();
        g_fake[1].undeclared.insert("packages");
        std::map<std::string, std::string> saved;
        {
            Collector first(all_plugins());
            REQUIRE(first.collect().has_value());
            REQUIRE(first.kv.at(kUnknownTotal) == "1");
            saved = first.kv;
        }
        // A reconnect or restart builds a new source over the same KV: the count continues.
        Collector rebuilt(all_plugins());
        rebuilt.kv = saved;
        REQUIRE(rebuilt.collect().has_value());
        CHECK(rebuilt.kv.at(kUnknownTotal) == "2");
        std::map<std::string, std::string> tags;
        yuzu::agent::emit_sync_completeness_unknown_tag(
            tags, [&rebuilt](const std::string& k) -> std::optional<std::string> {
                const auto it = rebuilt.kv.find(k);
                return it == rebuilt.kv.end() ? std::nullopt : std::optional<std::string>(it->second);
            });
        CHECK(tags.at("yuzu.sync.installed_software.completeness_unknown_total") == "2");
    }
    SECTION("PARTIAL is constrained but is not an UNKNOWN answer: not counted") {
        fake_mac();
        g_fake[1].result_status["packages"] = {YUZU_RESULT_STATUS_OK, kPartial, "x"};
        Collector c(all_plugins());
        const auto got = c.collect();
        REQUIRE(got.has_value());
        const auto pk_secs = sections_of(got->first);
        const V3Sec* pk = find_sec(pk_secs, "pkg_inventory.packages");
        REQUIRE(pk != nullptr);
        CHECK(pk->status == "constrained");
        CHECK(pk->token == "x");
        CHECK(c.kv.count(kUnknownTotal) == 0);
    }
    SECTION("managers CONSTRAINED/PARTIAL with a present row: no opt-in, status-only") {
        fake_mac();
        g_fake[1].out["managers"] = constrained_managers_with_present_row();
        g_fake[1].result_status["managers"] = {YUZU_RESULT_STATUS_CONSTRAINED, kPartial, "x"};
        CHECK(section_of(all_plugins(), "pkg_inventory.managers")->status == "constrained");
    }
    SECTION("in-band unsupported wins over UNAVAILABLE/PARTIAL (WOF on mac)") {
        fake_mac();
        g_fake[2].result_status["list"] = {YUZU_RESULT_STATUS_UNAVAILABLE, kPartial, "r"};
        const auto s = section_of(all_plugins(), "windows_optional_features.list");
        REQUIRE(s.has_value());
        CHECK(s->status == "not_collected");
        CHECK(s->token == "unsupported");
    }
}

TEST_CASE("collector: installed_software carries the 01:00-05:00 local nightly window and no skip ladder",
          "[sync][collector][window]") {
    // The only place the window is set: every other source keeps a plain 24 h phase slot.
    fake_mac();
    const Collector c(all_plugins());
    REQUIRE(c.src.window);
    CHECK(c.src.window->start_min == 60);
    CHECK(c.src.window->end_min == 300);
    // A v3 collect always produces a report (a failing facet is a section), so there is no skip
    // to back off from; the four hooks are what the scheduler drives.
    CHECK_FALSE(c.src.skip_backoff);
    CHECK(c.src.on_force_full);
    CHECK(c.src.wants_blob);
    CHECK(c.src.on_ack);
    CHECK(c.src.has_more);
}

// --- Adapter characterisation: the whole observable result of each status-row adapter ---
//
// Every cell asserts the whole observable result of an adapter: status, reason, entry count and
// ALL sixteen fields of every entry. The cells reach the adapters only through the four binders
// below, so how an adapter is bound is the binders' concern alone and the expectations stay put. Status rows are written as raw text (not through a formatter) so
// they are independent of the producer.

namespace {

std::string show_entry(const SwEntry& e) {
    std::string s;
    for (const std::string* f : {&e.name, &e.version, &e.publisher, &e.install_date, &e.kind,
                                 &e.ecosystem, &e.epoch, &e.release, &e.arch, &e.signature_status,
                                 &e.distro_id, &e.distro_version, &e.install_location,
                                 &e.attributes, &e.package_id, &e.source}) {
        s += *f;
        s += ',';
    }
    return s;
}

std::string show(const AdaptedRows& r) {
    std::string s = r.status == Status::ok            ? "ok"
                    : r.status == Status::unsupported ? "unsupported"
                    : r.status == Status::constrained ? "constrained"
                                                      : "failed";
    s += "|reason=" + r.reason + "|n=" + std::to_string(r.entries.size());
    for (const auto& e : r.entries)
        s += "|" + show_entry(e);
    return s;
}

// Expected-result builders (the entry text is built through show_entry, so a dropped or
// reordered field is a visible difference, not a silently shorter string).
std::string res(std::string_view status, std::string_view reason,
                std::initializer_list<SwEntry> es = {}) {
    std::string s =
        std::string(status) + "|reason=" + std::string(reason) + "|n=" + std::to_string(es.size());
    for (const auto& e : es)
        s += "|" + show_entry(e);
    return s;
}

SwEntry entry_of(std::string name, std::string version, std::string publisher, std::string kind,
                 std::string ecosystem, std::string package_id = {}, std::string release = {},
                 std::string arch = {}) {
    SwEntry e;
    e.name = std::move(name);
    e.version = std::move(version);
    e.publisher = std::move(publisher);
    e.kind = std::move(kind);
    e.ecosystem = std::move(ecosystem);
    e.package_id = std::move(package_id);
    e.release = std::move(release);
    e.arch = std::move(arch);
    return e;
}

std::string st(std::string_view action, std::string_view level, std::string_view tokens) {
    return "status|" + std::string(action) + "|" + std::string(level) + "|" + std::string(tokens);
}

std::string crlf(std::string s) {
    std::string out;
    for (char c : s) {
        if (c == '\n')
            out += '\r';
        out += c;
    }
    return out;
}

// The four binders: the ONLY place the cells touch an adapter.
AdaptedRows bind_managers(const std::string& s) {
    return parse_pkg_inventory_managers_output(s);
}
AdaptedRows bind_packages(const std::string& s) {
    return parse_pkg_inventory_packages_output(s);
}
AdaptedRows bind_store(const std::string& s) {
    return parse_pkg_inventory_store_packages_output(s);
}
AdaptedRows bind_msi(const std::string& s) {
    return parse_msi_packages_list_inventory_output(s);
}

struct Grammar {
    std::string action;
    std::function<AdaptedRows(const std::string&)> bind;
    std::string mapped; // one row the adapter maps to exactly `entry`
    SwEntry entry;
    std::string unmapped;        // a row that is SEEN but maps to nothing
    std::string notseen;         // a row of the wrong shape: neither seen nor mapped
};

// Every status-grammar cell, shared by the four adapters that read `status|<action>|...`.
void check_status_matrix(const Grammar& g) {
    INFO("action=" << g.action);
    const std::string other = g.action == "packages" ? "managers" : "packages";
    const auto run = [&](std::initializer_list<std::string> lines) {
        return show(g.bind(nl(lines)));
    };
    const auto ok1 = res("ok", "", {g.entry});

    // supported: reason stays empty at 4 fields and at 5+ (field 4 is parsed, not surfaced)
    CHECK(run({st(g.action, "supported", "-"), g.mapped}) == ok1);
    CHECK(run({st(g.action, "supported", "tok"), g.mapped}) == ok1);
    CHECK(run({st(g.action, "supported", "tok|extra"), g.mapped}) == ok1);
    CHECK(run({st(g.action, "supported", "-|a|b|c"), g.mapped}) == ok1);
    CHECK(run({st(g.action, "supported", "-")}) == res("ok", ""));
    // order independence, blank lines, a trailing status row
    CHECK(show(g.bind(g.mapped + "\n\n" + st(g.action, "supported", "-") + "\n")) == ok1);
    // CRLF
    CHECK(show(g.bind(crlf(nl({st(g.action, "supported", "-"), g.mapped})))) == ok1);

    // unsupported clears entries, whatever followed; reason empty
    CHECK(run({st(g.action, "unsupported", "linux:no_such")}) == res("unsupported", ""));
    CHECK(run({st(g.action, "unsupported", "linux:no_such"), g.mapped}) == res("unsupported", ""));
    CHECK(run({st(g.action, "unsupported", "t|extra"), g.mapped}) == res("unsupported", ""));

    // constrained: field 4 is the reason, and no row of the answer is ever taken
    CHECK(run({st(g.action, "constrained", "tok"), g.mapped}) == res("constrained", "tok"));
    CHECK(run({st(g.action, "constrained", "tok|extra"), g.mapped}) == res("constrained", "tok"));
    CHECK(show(g.bind(crlf(nl({st(g.action, "constrained", "tok"), g.mapped})))) ==
          res("constrained", "tok"));
    CHECK(run({st(g.action, "constrained", "tok"), g.unmapped}) == res("constrained", "tok"));
    CHECK(run({st(g.action, "constrained", "tok")}) == res("constrained", "tok"));
    CHECK(run({st(g.action, "constrained", "tok"), g.notseen}) == res("constrained", "tok"));
    // an escaped pipe in a status token is cut at the raw split (format escapes, parse does not)
    CHECK(run({"status|" + g.action + "|constrained|a\\|b", g.mapped}) ==
          res("constrained", "a\\"));

    // bad status: zero or two counted status rows, a short row, an unknown level
    const std::string bad = res("failed", "bad status");
    CHECK(run({g.mapped}) == bad);
    CHECK(run({}) == bad);
    CHECK(run({"status|" + g.action + "|supported", g.mapped}) == bad);
    CHECK(run({"status", g.mapped}) == bad);
    CHECK(run({"status|", g.mapped}) == bad);
    CHECK(run({"status|" + g.action, g.mapped}) == bad);
    CHECK(run({st(g.action, "supported", "-"), st(g.action, "supported", "-"), g.mapped}) == bad);
    CHECK(run({st(g.action, "supported", "-"), st(g.action, "constrained", "t"), g.mapped}) == bad);
    CHECK(run({st(g.action, "supported", "-"), st(g.action, "unsupported", "t")}) == bad);
    CHECK(run({st(other, "supported", "-"), g.mapped}) == bad);
    for (const char* level : {"bogus", "", "Supported", "supported ", "SUPPORTED", "constrained2"})
        CHECK(run({st(g.action, level, "-"), g.mapped}) == bad);
    // an unknown-level row still counts: beside a valid one that is two status rows
    CHECK(run({st(g.action, "bogus", "-"), st(g.action, "supported", "-"), g.mapped}) == bad);
    // a status row for another action, or a too-short one, is not counted: it neither fails the
    // action nor stands in for its own status row
    CHECK(run({st(other, "supported", "-"), st(g.action, "supported", "-"), g.mapped}) == ok1);
    CHECK(run({"status|" + g.action + "|supported", st(g.action, "supported", "-"), g.mapped}) ==
          ok1);

    // data rows: a wrong-shaped row is dropped, status still decides
    CHECK(run({st(g.action, "supported", "-"), g.notseen, g.mapped, g.notseen}) == ok1);
    CHECK(run({st(g.action, "supported", "-"), g.unmapped}) == res("ok", ""));
    CHECK(run({st(g.action, "supported", "-"), g.unmapped, g.mapped}) == ok1);
    CHECK(run({st(g.action, "supported", "-"), "", "garbage", "|", "||||", g.mapped}) == ok1);
    // a ten-token status row for this action still counts as a status row (a second one: bad)
    CHECK(run({st(g.action, "supported", "-"),
               "status|" + g.action + "|supported|-|-|-|-|-|-|-"}) == bad);
}

} // namespace

TEST_CASE("characterisation: packages", "[sync][characterisation][adapter]") {
    Grammar g{"packages",
              bind_packages,
              "package|homebrew|wget|1.24|formula",
              entry_of("wget", "1.24", "", "pkg", "brew"),
              "package|homebrew|mystery|1.0|bogus",
              "package|homebrew|onlythree"};
    check_status_matrix(g);

    const auto run = [](std::initializer_list<std::string> lines) {
        return show(bind_packages(nl(lines)));
    };
    const std::string sup = st("packages", "supported", "-");
    SECTION("row mapping") {
        CHECK(run({sup, "package|homebrew|firefox|130.0|cask"}) ==
              res("ok", "", {entry_of("firefox", "130.0", "", "app", "brew")}));
        CHECK(run({sup, "package|homebrew|a|1|formula", "package|homebrew|a|1|formula"}) ==
              res("ok", "",
                  {entry_of("a", "1", "", "pkg", "brew"), entry_of("a", "1", "", "pkg", "brew")}));
        // an empty version is carried, an empty name is seen and not mapped
        CHECK(run({sup, "package|homebrew|a||formula"}) ==
              res("ok", "", {entry_of("a", "", "", "pkg", "brew")}));
        CHECK(run({sup, "package|homebrew||1|formula"}) == res("ok", ""));
    }
    SECTION("rows that are not mapped") {
        CHECK(run({sup, "package|snap|x|1|formula"}) == res("ok", ""));
        CHECK(run({sup, "package|homebrew|a|1|formula|extra"}) == res("ok", ""));
        CHECK(run({sup, "package|homebrew|a|1"}) == res("ok", ""));
        CHECK(run({sup, "manager|homebrew|present|-|/|-|-"}) == res("ok", ""));
        CHECK(run({sup, "inv|homebrew|a|1|formula"}) == res("ok", ""));
        CHECK(run({sup, "package|Homebrew|a|1|formula"}) == res("ok", ""));
        CHECK(run({sup, "package|homebrew|a|1|Formula"}) == res("ok", ""));
    }
    SECTION("a long field is clamped to the wire cap") {
        const auto r = bind_packages(nl({sup, "package|homebrew|" + std::string(2000, 'n') + "|" +
                                                  std::string(2000, 'v') + "|formula"}));
        REQUIRE(r.entries.size() == 1);
        CHECK(r.entries[0].name == std::string(1024, 'n'));
        CHECK(r.entries[0].version == std::string(1024, 'v'));
    }
    SECTION("a constrained answer carries its token and none of its rows") {
        const auto out =
            nl({st("packages", "constrained", "tok"), "package|homebrew|wget|1.24|formula"});
        CHECK(show(parse_pkg_inventory_packages_output(out)) == res("constrained", "tok"));
    }
}

TEST_CASE("characterisation: store_packages", "[sync][characterisation][adapter]") {
    Grammar g{"store_packages",
              bind_store,
              "package|snap|btop|1.4.7|app|1073|-|-|active",
              entry_of("btop", "1.4.7", "", "app", "snap", "", "1073"),
              "package|snap|btop|1|app|1|-|-|inactive",
              "package|snap|btop|1|app|1|-|-"};
    check_status_matrix(g);

    const auto run = [](std::initializer_list<std::string> lines) {
        return show(bind_store(nl(lines)));
    };
    const std::string sup = st("store_packages", "supported", "-");
    SECTION("row mapping") {
        CHECK(
            run({sup, "package|flatpak|org.x.App|-|app|abc|x86_64|stable|active"}) ==
            res("ok", "", {entry_of("org.x.App", "", "", "app", "flatpak", "", "abc", "x86_64")}));
        // flatpak never carries a version, even when the row has one
        CHECK(run({sup, "package|flatpak|org.x.App|9.9|runtime|abc|-|stable|active"}) ==
              res("ok", "", {entry_of("org.x.App", "", "", "pkg", "flatpak", "", "abc", "")}));
        // snap: version `-` is honest-empty, kind other than `app` is pkg, release `-` is empty
        CHECK(run({sup, "package|snap|core22|-|base|-|-|-|active"}) ==
              res("ok", "", {entry_of("core22", "", "", "pkg", "snap")}));
        // snap ignores arch (field 6)
        CHECK(run({sup, "package|snap|x|2|app|7|amd64|-|active"}) ==
              res("ok", "", {entry_of("x", "2", "", "app", "snap", "", "7", "")}));
    }
    SECTION("seen but not mapped") {
        CHECK(run({sup, "package|homebrew|a|1|app|1|-|-|active"}) == res("ok", ""));
        CHECK(run({sup, "package|snap|a|1|app|1|-|-|unknown"}) == res("ok", ""));
        CHECK(run({sup, "package|snap||1|app|1|-|-|active"}) == res("ok", ""));
        // a constrained answer is status-only whatever was seen
        CHECK(run({st("store_packages", "constrained", "tok"),
                   "package|homebrew|a|1|app|1|-|-|active"}) == res("constrained", "tok"));
    }
    SECTION("over-wide and short rows are dropped, not truncated") {
        CHECK(run({sup, "package|snap|a|1|app|1|-|-|active|extra"}) == res("ok", ""));
        CHECK(run({sup, "package|snap|a|1|app|1|-|active"}) == res("ok", ""));
    }
}

TEST_CASE("characterisation: managers", "[sync][characterisation][adapter]") {
    Grammar g{"managers",
              bind_managers,
              "manager|homebrew|present|-|/opt/homebrew|-|-",
              entry_of("homebrew", "", "Homebrew", "app", "brew"),
              "manager|snap|present|2.60|/|-|-",
              "manager|homebrew|present|-|/opt/homebrew|-"};
    check_status_matrix(g);

    const auto run = [](std::initializer_list<std::string> lines) {
        return show(bind_managers(nl(lines)));
    };
    const std::string sup = st("managers", "supported", "-");
    const std::string hb = "manager|homebrew|present|4.1|/opt/homebrew|-|-";
    SECTION("presence row fields") {
        CHECK(run({sup, hb}) == res("ok", "", {entry_of("homebrew", "4.1", "Homebrew", "app", "brew")}));
        CHECK(run({sup, hb, "manager|homebrew|present|-|/usr/local|-|-"}) ==
              res("ok", "",
                  {entry_of("homebrew", "4.1", "Homebrew", "app", "brew"),
                   entry_of("homebrew", "", "Homebrew", "app", "brew")}));
    }
    SECTION("a present non-homebrew manager is seen and dropped") {
        for (const char* m :
             {"dpkg", "apt", "rpm", "dnf", "pacman", "apk", "snap", "flatpak", "something_new"}) {
            const std::string row = std::string("manager|") + m + "|present|1.0|/|-|-";
            INFO(m);
            CHECK(run({sup, row}) == res("ok", ""));
            CHECK(run({st("managers", "constrained", "tok"), row}) == res("constrained", "tok"));
        }
        // a dropped manager next to a mapped one: constrained takes neither
        CHECK(run({st("managers", "constrained", "tok"), "manager|snap|present|1|/|-|-", hb}) ==
              res("constrained", "tok"));
    }
    SECTION("an unavailable manager is neither seen nor mapped") {
        const std::string un =
            "manager|homebrew|unavailable|-|/usr/local|-|macos:homebrew_cellar:permission_denied";
        CHECK(run({sup, un}) == res("ok", ""));
        CHECK(run({st("managers", "constrained", "tok"), un}) == res("constrained", "tok"));
        CHECK(run({st("managers", "constrained", "tok"), un, "manager|snap|present|1|/|-|-"}) ==
              res("constrained", "tok"));
    }
    SECTION("over-wide rows are dropped, not truncated") {
        CHECK(run({sup, hb + "|extra"}) == res("ok", ""));
        CHECK(run({st("managers", "constrained", "tok"), hb + "|extra"}) == res("constrained", "tok"));
    }
    SECTION("supported keeps no reason, whatever field 4 holds") {
        CHECK(run({st("managers", "supported", "tok|more"), hb}) ==
              res("ok", "", {entry_of("homebrew", "4.1", "Homebrew", "app", "brew")}));
    }
    SECTION("unknown level fails even with a present row") {
        CHECK(run({st("managers", "bogus", "tok"), hb}) == res("failed", "bad status"));
    }
}

TEST_CASE("characterisation: msi list_inventory",
          "[sync][characterisation][adapter][msi_packages]") {
    const std::string code = "{AAAAAAAA-0000-0000-0000-000000000001}";
    Grammar g{"list_inventory",
              bind_msi,
              "inv|" + code + "|App|1.0|Pub",
              entry_of("App", "1.0", "Pub", "pkg", "msi", code),
              "inv|" + code + "||1.0|Pub",
              "inv|" + code + "|App|1.0"};
    check_status_matrix(g);

    const auto run = [](std::initializer_list<std::string> lines) {
        return show(bind_msi(nl(lines)));
    };
    const std::string sup = st("list_inventory", "supported", "-");
    SECTION("row mapping") {
        // an empty code is mapped with an empty package_id; case is carried verbatim
        CHECK(run({sup, "inv||n|1|p"}) == res("ok", "", {entry_of("n", "1", "p", "pkg", "msi")}));
        CHECK(run({sup, "inv|{aaaaaaaa-0000-0000-0000-000000000001}|n||"}) ==
              res("ok", "",
                  {entry_of("n", "", "", "pkg", "msi", "{aaaaaaaa-0000-0000-0000-000000000001}")}));
    }
    SECTION("an optional sixth token is the upgrade code: a row of that width is mapped, never "
            "dropped") {
        // `show` renders the attributes field, so a sixth token that is not a braced GUID is
        // pinned here to leave it empty; a valid upgrade code is pinned in "msi_packages adapter:
        // row shape".
        CHECK(run({sup, "inv|" + code + "|App|1.0|Pub|extra"}) ==
              res("ok", "", {entry_of("App", "1.0", "Pub", "pkg", "msi", code)}));
        CHECK(run({sup, "inv|" + code + "|App|1.0|Pub|"}) ==
              res("ok", "", {entry_of("App", "1.0", "Pub", "pkg", "msi", code)}));
    }
    SECTION("rows that are not mapped") {
        CHECK(run({sup, "inv|" + code + "|App|1.0|Pub|extra|more"}) == res("ok", ""));
        CHECK(run({sup, "msi|" + code + "|App|1.0|-"}) == res("ok", ""));
        CHECK(run({sup, "package|homebrew|a|1|formula"}) == res("ok", ""));
        CHECK(run({sup, "INV|" + code + "|App|1.0|Pub"}) == res("ok", ""));
    }
    SECTION("a status row for the pkg_inventory `packages` action is not this action's") {
        CHECK(run({st("packages", "supported", "-"), "inv|" + code + "|App|1.0|Pub"}) ==
              res("failed", "bad status"));
    }
}

// Collector level: the section hashes of each committed plugin sample, pinned, plus the report
// hash. A section hash is hashed byte-identically on agent and server (ADR-0016), so any
// movement here is a one-sided change (the cross-side vectors themselves are pinned in
// test_installed_software_v3.cpp). Re-measure ONLY on a sample recapture, the same rule as the
// record counts above.
//
// Every row carries a non-empty publisher (a declared vendor, else `via:<ecosystem>`), so the
// digests include it. The macOS and Linux values were measured on a macOS host. The Windows leg
// compiles different adapters (the python vendor column, the three pkg_inventory collectors,
// DISM), so its pins are measured on the Windows leg.
namespace {
std::map<std::string, std::string> section_hashes_of(const std::string& blob) {
    std::map<std::string, std::string> out;
    for (const auto& sec : sections_of(blob)) {
        if (sec.status == "full")
            out[sec.facet] = yuzu::agent::v3_section_hash(entries_of(sec));
    }
    return out;
}
} // namespace

TEST_CASE("characterisation: collector section digests are byte-pinned",
          "[sync][characterisation][collector]") {
    const auto digests = [](const char* what) {
        const auto got = collect_with(all_plugins());
        INFO(what);
        REQUIRE(got.has_value());
        return std::make_pair(section_hashes_of(got->first), got->second);
    };
    constexpr const char* kEmpty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    // The three runtimes facets answer a clean, empty read in every sample-shaped run: an
    // honest-empty FULL section each (the server retires the stored rows of a facet it holds).
    const auto check_empty_runtimes = [&](const std::map<std::string, std::string>& hashes) {
        for (const char* f : {"runtimes.python", "runtimes.dotnet", "runtimes.jvm"})
            CHECK(hashes.at(f) == kEmpty);
    };
    SECTION("Mac-shaped run") {
        fake_mac();
        const auto [hashes, report] = digests("mac");
        REQUIRE(hashes.size() == 6);
        CHECK(hashes.at("installed_apps.list_inventory") == "7f6ab928ffd3a55da28fccb937c17502b81cc0b1407e88c1b1337b9432c89e86");
        CHECK(hashes.at("pkg_inventory.packages") == "5f2253ea65deddf2253a7ddf4ca4cce6df17b1c21baf9150da1ceeaa9b2c782a");
        CHECK(hashes.at("pkg_inventory.managers") == "e3131d004316be18633e1e86d3d625fe525ccbe1b8a78b221f0aae3f700adcae");
        check_empty_runtimes(hashes);
        CHECK(report == "v3:d8a8d7cd7d8556ee447690f9410435545062cd8c2f742bbc5908e3570b183470");
    }
#if defined(_WIN32)
    SECTION("Windows-shaped run") {
        // TODO(gate 4, kingsley): measure the Windows-leg digests on the Windows run; the macOS
        // host cannot produce them (different adapters compile in) and they are NOT guessed here.
        fake_windows();
        const auto [hashes, report] = digests("windows");
        REQUIRE(hashes.size() == 6);
        CHECK_FALSE(report.empty());
    }
#else
    SECTION("Windows-shaped run (the capture-fed facets; the Windows-leg digests are measured on kingsley)") {
        fake_windows();
        const auto [hashes, report] = digests("windows");
        REQUIRE(hashes.size() == 6);
        CHECK(hashes.at("installed_apps.list_inventory") == "3a4d9e44e41fa7c91d2e07f2df0c687863bdc3fa42bd78d5914ac20d692cd5d0");
        CHECK(hashes.at("windows_optional_features.list") == "0087ac29fe70cd0b85a5cd15c0a9127fb03794965f04a88164d8536b30afdd23");
        CHECK(hashes.at("msi_packages.list_inventory") == "549d2fa0ebd33cf9ab881077fade8a0252ccf352d0e63c7d38760802afeed3ce");
        check_empty_runtimes(hashes);
        CHECK(report == "v3:619940c261b1bc65615c6457e17158764a2d805cb48fc72dfd4ce12393ac66d1");
    }
#endif
    SECTION("a constrained managers answer drops only the managers facet from the report") {
        fake_mac();
        const auto base = digests("mac");
        g_fake[1].out["managers"] = constrained_managers_with_present_row();
        const auto got = digests("mac+constrained managers");
        CHECK(got.first.size() == 5);
        CHECK(got.first.count("pkg_inventory.managers") == 0);
        for (const char* f : {"installed_apps.list_inventory", "pkg_inventory.packages"})
            CHECK(got.first.at(f) == base.first.at(f)); // untouched byte for byte
        CHECK(got.second != base.second);
    }
}

TEST_CASE("characterisation: collector section statuses per status mix",
          "[sync][characterisation][collector]") {
    struct Case {
        int fake;
        const char* plugin;
        const char* action;
        bool windows; // which sample set the other actions come from
    };
    const Case cases[] = {{1, "pkg_inventory", "packages", false},
                          {1, "pkg_inventory", "store_packages", false},
                          {1, "pkg_inventory", "managers", false},
                          {3, "msi_packages", "list_inventory", true},
                          {4, "runtimes", "python", false},
                          {4, "runtimes", "dotnet", false},
                          {4, "runtimes", "jvm", false}};
    using P = std::pair<std::string, std::string>;
    for (const auto& c : cases) {
        INFO(c.plugin << "." << c.action);
        const std::string source = std::string(c.plugin) + "." + c.action;
        const std::string a = c.action;
        const auto with = [&](const std::string& output) {
            c.windows ? fake_windows() : fake_mac();
            g_fake[c.fake].out[c.action] = output;
            const auto s = section_of(all_plugins(), source);
            REQUIRE(s.has_value());
            return P{s->status, s->token};
        };
        // A constrained answer is a status-only section with the status token, with or without a
        // row, and with a row of the wrong shape: the rows of an incomplete read are never used.
        CHECK(with(nl({st(a, "constrained", "tok")})) == P{"constrained", "tok"});
        CHECK(with(nl({st(a, "constrained", "tok"), "garbage|row"})) == P{"constrained", "tok"});
        // zero, two, short and mis-levelled status rows
        CHECK(with("") == P{"constrained", "bad_status"});
        CHECK(with(nl({"status|" + a + "|supported"})) == P{"constrained", "bad_status"});
        CHECK(with(nl({st(a, "supported", "-"), st(a, "supported", "-")})) ==
              P{"constrained", "bad_status"});
        CHECK(with(nl({st(a, "wrong", "-")})) == P{"constrained", "bad_status"});
        // unsupported is reported not_collected
        CHECK(with(nl({st(a, "unsupported", "tok")})) == P{"not_collected", "unsupported"});
        // supported with zero rows is a legitimate answer: an honest-empty full section
        CHECK(with(nl({st(a, "supported", "-")})) == P{"full", ""});
    }
    SECTION("managers: a constrained answer naming only an unmapped present row is still constrained") {
        fake_mac();
        g_fake[1].out["managers"] =
            nl({st("managers", "constrained", "tok"), "manager|dpkg|present|1.0|/|-|-"});
        const auto s = section_of(all_plugins(), "pkg_inventory.managers");
        REQUIRE(s.has_value());
        CHECK(s->status == "constrained");
        CHECK(s->token == "tok");
    }
}

// The collector's manager -> ecosystem table (kManagerEcosystems), pinned through the adapters it
// serves: every row reaches the wire with its ecosystem, and the three rows that must NOT map stay
// unmapped. The published-value half (every emitted ecosystem is in the vocabulary) is
// tests/test_software_vocabulary_consistency.py, which reads the table's `.ecosystem = "..."`.
TEST_CASE("manager-ecosystem table: each row maps through its own action only",
          "[sync][characterisation][adapter]") {
    SECTION("homebrew -> brew, through packages and the managers presence row") {
        CHECK(show(bind_packages(
                  nl({st("packages", "supported", "-"), "package|homebrew|wget|1.24|formula"}))) ==
              res("ok", "", {entry_of("wget", "1.24", "", "pkg", "brew")}));
        CHECK(show(bind_managers(nl({st("managers", "supported", "-"),
                                     "manager|homebrew|present|4.1|/opt/homebrew|-|-"}))) ==
              res("ok", "", {entry_of("homebrew", "4.1", "Homebrew", "app", "brew")}));
    }
    SECTION("snap -> snap and flatpak -> flatpak, through store_packages") {
        CHECK(show(bind_store(nl({st("store_packages", "supported", "-"),
                                  "package|snap|btop|1.4.7|app|1073|-|-|active"}))) ==
              res("ok", "", {entry_of("btop", "1.4.7", "", "app", "snap", "", "1073")}));
        CHECK(
            show(bind_store(nl({st("store_packages", "supported", "-"),
                                "package|flatpak|org.x.App|-|app|abc|x86_64|stable|active"}))) ==
            res("ok", "", {entry_of("org.x.App", "", "", "app", "flatpak", "", "abc", "x86_64")}));
    }
    SECTION("a manager is never mapped through another manager's action") {
        // snap inside `packages`: not even seen. homebrew inside `store_packages`: seen, unmapped.
        CHECK(show(bind_packages(nl({st("packages", "supported", "-"),
                                     "package|snap|x|1|formula"}))) == res("ok", ""));
        CHECK(show(bind_store(nl({st("store_packages", "supported", "-"),
                                  "package|homebrew|x|1|app|1|-|-|active"}))) == res("ok", ""));
        // snap and flatpak have no presence row: dropped from `managers`
        for (const char* m : {"snap", "flatpak"}) {
            CHECK(show(bind_managers(nl({st("managers", "supported", "-"),
                                         std::string("manager|") + m + "|present|1|/|-|-"}))) ==
                  res("ok", ""));
        }
    }
    SECTION("a constrained managers answer is status-only whatever manager it names") {
        for (const char* m : {"snap", "flatpak", "dpkg"}) {
            CHECK(show(bind_managers(nl({st("managers", "constrained", "tok"),
                                         std::string("manager|") + m + "|present|1|/|-|-"}))) ==
                  res("constrained", "tok"));
        }
    }
}

// runtimes.python through the COLLECTOR (the adapter cases below call the parser directly): the
// table row is what wires the plugin in, so removing it turns a section here red.
TEST_CASE("collector: runtimes.python contributes sourced rows; a constrained or PARTIAL Python read "
          "is status-only and costs only its own facet",
          "[sync][collector][runtimes]") {
    const std::string python_row =
        "python|cpython|3.13.1|/Library/Frameworks/Python.framework/Versions/3.13|org.python.python";
    const auto python_records = [](const std::string& blob) {
        std::size_t n = 0;
        for (const auto& rec : plus_records(blob)) {
            const auto f = fields_of(rec);
            REQUIRE(f.size() == 16);
            // Every record sourced runtimes.python is a python-ecosystem Python entry, and back.
            CHECK((f[15] == "runtimes.python") == (f[5] == "python"));
            if (f[15] != "runtimes.python") continue;
            ++n;
            CHECK(f[0] == "Python");
            CHECK(f[1] == "3.13.1");
            CHECK(f[4] == "app");
        }
        return n;
    };
    SECTION("a python row becomes one sourced python record beside the other sources") {
        fake_mac();
        g_fake[4].out["python"] = nl({supported_status("python"), python_row});
        const auto got = collect_with(all_plugins());
        REQUIRE(got.has_value());
        CHECK(python_records(got->first) == 1);
        CHECK(plus_records(got->first).size() == 419 + 69 + 1 + 1);
    }
    SECTION("escaped pipes in the free-text fields do not cost the sourced row") {
        // Built by the real producer: vendor and install_path go through safe_output_field, so a
        // literal pipe reaches the collector as `\|` and must not read as a sixth field.
        yuzu::runtimes::PythonRecord rec;
        rec.flavour = yuzu::runtimes::PythonFlavour::cpython;
        rec.version = "3.13.1";
        rec.install_path = "C:\\Python|313\\";
        rec.vendor = "org.python|custom";
        const auto piped = yuzu::runtimes::python_row(rec);
        REQUIRE(piped.find("\\|") != std::string::npos);
        fake_mac();
        g_fake[4].out["python"] = nl({supported_status("python"), piped});
        const auto got = collect_with(all_plugins());
        REQUIRE(got.has_value());
        CHECK(python_records(got->first) == 1);
        CHECK(plus_records(got->first).size() == 419 + 69 + 1 + 1);
    }
    SECTION("a clean empty read contributes nothing and does not skip the cycle") {
        fake_mac();
        const auto got = collect_with(all_plugins());
        REQUIRE(got.has_value());
        CHECK(python_records(got->first) == 0);
        CHECK(plus_records(got->first).size() == 419 + 69 + 1);
    }
    SECTION("a constrained status reports the python facet status-only, even one that carries a row") {
        fake_mac();
        g_fake[4].out["python"] =
            nl({st("python", "constrained", "linux:runtimes:permission_denied"), python_row});
        // The real leg also types the answer CONSTRAINED + PARTIAL (runtimes_legs.hpp emit_read).
        g_fake[4].result_status["python"] = {YUZU_RESULT_STATUS_CONSTRAINED,
                                             YUZU_RESULT_COMPLETENESS_PARTIAL,
                                             "linux:runtimes:permission_denied"};
        const auto got = collect_with(all_plugins());
        REQUIRE(got.has_value());
        CHECK(python_records(got->first) == 0);
        CHECK(plus_records(got->first).size() == 419 + 69 + 1); // every other source's rows survive
        const auto secs = sections_of(got->first);
        const V3Sec* py = find_sec(secs, "runtimes.python");
        REQUIRE(py != nullptr);
        CHECK(py->status == "constrained");
        CHECK(py->token == "linux:runtimes:permission_denied");
    }
    SECTION("a supported status with typed PARTIAL completeness is constrained, with the provenance") {
        fake_mac();
        g_fake[4].out["python"] = nl({supported_status("python"), python_row});
        g_fake[4].result_status["python"] = {YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_PARTIAL,
                                             "x"};
        const auto s = section_of(all_plugins(), "runtimes.python");
        REQUIRE(s.has_value());
        CHECK(s->status == "constrained");
        CHECK(s->token == "x");
        CHECK(s->adds.empty());
    }
}

// runtimes.python adapter
TEST_CASE("runtimes python adapter: real-capture rows map to Python / app / python",
          "[sync][parse][adapter][runtimes]") {
    using Status = AdaptedRows::Status;
    // Rows as the plugin emits them over the committed captures: the debian:bookworm listing
    // (major.minor only on Linux), the python.org 3.13.1 framework plist (macOS) and a Windows
    // PythonCore tag (flavour/path are dropped: no installed_software slot; the vendor column
    // is the publisher, and `-` stays empty for the collector's via:python label).
    const auto r = parse_runtimes_python_output(
        nl({"status|python|supported|-",
            "python|unmodelled|3.11|/usr/bin/python3.11|-",
            "python|cpython|3.13.1|/Library/Frameworks/Python.framework/Versions/3.13|org.python.python",
            "python|cpython|3.14.6|C:/Python314/|PythonCore"}), /*vendor_column_is_vendor=*/true);
    REQUIRE(r.status == Status::ok);
    REQUIRE(r.entries.size() == 3);
    const char* versions[] = {"3.11", "3.13.1", "3.14.6"};
    const char* publishers[] = {"", "org.python.python", "PythonCore"};
    for (std::size_t i = 0; i < 3; ++i) {
        CHECK(r.entries[i].name == "Python");
        CHECK(r.entries[i].version == versions[i]);
        CHECK(r.entries[i].kind == "app");
        CHECK(r.entries[i].ecosystem == "python");
        CHECK(r.entries[i].publisher == publishers[i]);
    }
}

TEST_CASE("runtimes python adapter: macOS ignores the vendor column (a bundle id, not a vendor)",
          "[sync][parse][adapter][runtimes]") {
    using Status = AdaptedRows::Status;
    const auto out = nl({"status|python|supported|-",
                         "python|cpython|3.13.1|/Library/Frameworks/Python.framework/Versions/3.13|org.python.python",
                         "python|cpython|3.12.4|/opt/py|Some Vendor"});
    SECTION("vendor column is an identifier: publisher stays empty for the via:python label") {
        const auto r = parse_runtimes_python_output(out, /*vendor_column_is_vendor=*/false);
        REQUIRE(r.status == Status::ok);
        REQUIRE(r.entries.size() == 2);
        CHECK(r.entries[0].version == "3.13.1");
        CHECK(r.entries[0].publisher.empty());
        CHECK(r.entries[1].publisher.empty());
    }
    SECTION("vendor column is a vendor (Windows, Linux): read as the publisher") {
        const auto r = parse_runtimes_python_output(out, /*vendor_column_is_vendor=*/true);
        REQUIRE(r.entries.size() == 2);
        CHECK(r.entries[0].publisher == "org.python.python");
        CHECK(r.entries[1].publisher == "Some Vendor");
    }
}

TEST_CASE("runtimes python adapter: rows built by the producer round-trip through escaped pipes",
          "[sync][parse][adapter][runtimes]") {
    using Status = AdaptedRows::Status;
    yuzu::runtimes::PythonRecord rec;
    rec.flavour = yuzu::runtimes::PythonFlavour::cpython;
    rec.version = "3.13.1";
    rec.install_path = "C:\\Python|313\\"; // a literal backslash folds to '/', a pipe to `\|`
    rec.vendor = "org.python|custom";
    const auto row = yuzu::runtimes::python_row(rec);
    // Pin the wire form the adapter has to read, so a producer change shows up here.
    REQUIRE(row == "python|cpython|3.13.1|C:/Python\\|313/|org.python\\|custom");
    SECTION("one piped vendor and path: one entry, version unchanged") {
        const auto r = parse_runtimes_python_output(nl({"status|python|supported|-", row}),
                                                    /*vendor_column_is_vendor=*/true);
        REQUIRE(r.status == Status::ok);
        REQUIRE(r.entries.size() == 1);
        CHECK(r.entries[0].version == "3.13.1");
        CHECK(r.entries[0].ecosystem == "python");
        CHECK(r.entries[0].publisher == "org.python|custom"); // the escape is undone
    }
    SECTION("more escaped pipes than the split width still read as five logical fields") {
        rec.vendor = "a|b|c|d|e|f|g|h|i|j|k|l";
        const auto r = parse_runtimes_python_output(
            nl({"status|python|supported|-", yuzu::runtimes::python_row(rec)}),
            /*vendor_column_is_vendor=*/true);
        REQUIRE(r.status == Status::ok);
        REQUIRE(r.entries.size() == 1);
        CHECK(r.entries[0].version == "3.13.1");
        CHECK(r.entries[0].publisher == "a|b|c|d|e|f|g|h|i|j|k|l");
    }
}

TEST_CASE("runtimes python adapter: `-` version is empty; malformed rows are dropped",
          "[sync][parse][adapter][runtimes]") {
    using Status = AdaptedRows::Status;
    const auto r = parse_runtimes_python_output(
        nl({"status|python|supported|-", "python|unmodelled|-|/usr/bin/python3.x|-",
            "python|cpython|3.1|/p", "jvm|jdk|17|/x|-", "python|cpython|3.2|/p|v|extra"}), /*vendor_column_is_vendor=*/true);
    REQUIRE(r.status == Status::ok);
    REQUIRE(r.entries.size() == 1);
    CHECK(r.entries[0].version.empty());
    CHECK(r.entries[0].ecosystem == "python");
    CHECK(r.entries[0].publisher.empty()); // vendor `-` = unknown: the collector labels it
}

TEST_CASE("runtimes python adapter: status grammar decides the answer", "[sync][parse][adapter][runtimes]") {
    using Status = AdaptedRows::Status;
    // No status row, or one for another action: bad status.
    CHECK(parse_runtimes_python_output(nl({"python|cpython|3.14.6|C:/P/|PythonCore"}),
                                       /*vendor_column_is_vendor=*/true)
              .status == Status::failed);
    CHECK(parse_runtimes_python_output(nl({"status|jvm|supported|-"}),
                                       /*vendor_column_is_vendor=*/true)
              .status == Status::failed);
    // constrained: zero entries even though a row was present, reason = the status tokens.
    const auto w = parse_runtimes_python_output(
        nl({"status|python|constrained|linux:runtimes:permission_denied",
            "python|unmodelled|3.11|/usr/bin/python3.11|-"}), /*vendor_column_is_vendor=*/true);
    CHECK(show(w) == res("constrained", "linux:runtimes:permission_denied"));
    // unsupported is skipped with no entries.
    const auto u = parse_runtimes_python_output(nl({"status|python|unsupported|macos:planned"}),
                                                /*vendor_column_is_vendor=*/true);
    CHECK(u.status == Status::unsupported);
    CHECK(u.entries.empty());
}

// --- middleware (SAM.2): the generic product adapter ---

namespace {
// REAL-CAPTURE-shaped row (IBM MQ 9.4.5.0 registered install; the leg reports VRM, 9.4.5):
// <id>|<title>|<name>|<version or ->|<install_path>|<edition or ->
constexpr const char* kMqRow = "ibm_mq|IBM MQ|Installation1|9.4.5|/opt/mqm|-";

AdaptedRows bind_mq(const std::string& s) { return parse_middleware_output(s, "ibm_mq"); }

SyncPluginMap with_middleware() {
    SyncPluginMap m = all_plugins();
    m["middleware"] = &kFakeMiddleware;
    return m;
}

std::size_t count_source(const std::string& blob, std::string_view source) {
    std::size_t n = 0;
    for (const auto& rec : plus_records(blob))
        if (fields_of(rec)[15] == source)
            ++n;
    return n;
}
} // namespace

TEST_CASE("middleware adapter: a row maps to the product table's entry",
          "[sync][parse][adapter][middleware]") {
    CHECK(show(bind_mq(nl({st("ibm_mq", "supported", "-"), kMqRow}))) ==
          res("ok", "", {entry_of("IBM MQ", "9.4.5", "IBM", "app", "ibm_mq")}));
    // `-` is the wire spelling of "no version": the honest-empty field is the empty string.
    CHECK(show(bind_mq(nl({st("ibm_mq", "supported", "-"),
                           "ibm_mq|IBM MQ|Installation2|-|/opt/mqm2|-"}))) ==
          res("ok", "", {entry_of("IBM MQ", "", "IBM", "app", "ibm_mq")}));
    // the edition column is not carried
    CHECK(show(bind_mq(nl({st("ibm_mq", "supported", "-"),
                           "ibm_mq|IBM MQ|Installation3|9.3.5.0|/opt/mqm3|Advanced"}))) ==
          res("ok", "", {entry_of("IBM MQ", "9.3.5.0", "IBM", "app", "ibm_mq")}));
    // two installations are two entries
    CHECK(bind_mq(nl({st("ibm_mq", "supported", "-"), kMqRow,
                      "ibm_mq|IBM MQ|Installation2|9.3.5.0|/opt/mqm2|-"}))
              .entries.size() == 2);
    // zero rows + supported is a legitimate "none installed"
    CHECK(show(bind_mq(nl({st("ibm_mq", "supported", "-")}))) == res("ok", ""));
}

TEST_CASE("middleware adapter: an action that is not in the product table fails",
          "[sync][parse][adapter][middleware]") {
    CHECK(show(parse_middleware_output(nl({st("nope", "supported", "-"), "nope|IBM MQ|n|1|/p|-"}),
                                       "nope")) ==
          res("failed", "unknown middleware product"));
    CHECK(show(parse_middleware_output("", "")) ==
          res("failed", "unknown middleware product"));
}

TEST_CASE("middleware adapter: a row is accepted only when its title equals the table title",
          "[sync][parse][adapter][middleware]") {
    const std::string good = kMqRow;
    CHECK(show(bind_mq(nl({st("ibm_mq", "supported", "-"), good}))) ==
          res("ok", "", {entry_of("IBM MQ", "9.4.5", "IBM", "app", "ibm_mq")}));
    for (const char* title : {"-", "", "ibm mq", "IBM MQ ", " IBM MQ", "IBM  MQ", "Oracle"}) {
        INFO("title=[" << title << "]");
        const std::string bad = std::string("ibm_mq|") + title + "|InstallationX|1.0|/opt/x|-";
        // dropped, siblings kept, the source stays ok
        CHECK(show(bind_mq(nl({st("ibm_mq", "supported", "-"), bad, good, bad}))) ==
              res("ok", "", {entry_of("IBM MQ", "9.4.5", "IBM", "app", "ibm_mq")}));
        CHECK(show(bind_mq(nl({st("ibm_mq", "supported", "-"), bad}))) == res("ok", ""));
        // a constrained answer is status-only whatever rows it holds
        CHECK(show(parse_middleware_output(nl({st("ibm_mq", "constrained", "tok"), bad}), "ibm_mq")) ==
              res("constrained", "tok"));
    }
}

TEST_CASE("middleware adapter: an escaped pipe in a free-text field is one field and not two",
          "[sync][parse][adapter][middleware]") {
    // safe_output_field writes a literal '|' as `\|`; a raw-pipe split would see seven tokens
    // and silently drop the row although the status is supported.
    CHECK(show(bind_mq(nl({st("ibm_mq", "supported", "-"),
                           "ibm_mq|IBM MQ|Inst\\|1|9.4.5.0|/opt/mq\\|east|-"}))) ==
          res("ok", "", {entry_of("IBM MQ", "9.4.5.0", "IBM", "app", "ibm_mq")}));
    // an escaped pipe does not hide a real extra field: still seven tokens, still rejected
    CHECK(bind_mq(nl({st("ibm_mq", "supported", "-"), "ibm_mq|IBM MQ|I\\|1|9.4|/p|-|extra"}))
              .entries.empty());
}

TEST_CASE("middleware adapter: status grammar and row shape",
          "[sync][parse][adapter][middleware]") {
    const std::string bad = res("failed", "bad status");
    // bad or missing status fails the cycle (it is not a constrained answer)
    CHECK(show(bind_mq(nl({kMqRow}))) == bad);
    CHECK(show(bind_mq("")) == bad);
    CHECK(show(bind_mq(nl({"status|ibm_mq|supported", kMqRow}))) == bad);
    CHECK(show(bind_mq(nl({st("ibm_mq", "bogus", "-"), kMqRow}))) == bad);
    CHECK(show(bind_mq(nl({st("oracle", "supported", "-"), kMqRow}))) == bad);
    CHECK(show(bind_mq(nl({st("ibm_mq", "supported", "-"), st("ibm_mq", "supported", "-"), kMqRow}))) ==
          bad);
    // unsupported: skipped silently, zero entries, no reason
    CHECK(show(bind_mq(nl({st("ibm_mq", "unsupported", "macos:planned"), kMqRow}))) ==
          res("unsupported", ""));
    // constrained: zero entries, reason = the tokens -- with rows, without rows, and with a row the
    // adapter would not even see
    const std::string tok = "linux:middleware:mqinst_ini:permission_denied";
    CHECK(show(bind_mq(nl({st("ibm_mq", "constrained", tok), kMqRow}))) == res("constrained", tok));
    CHECK(show(bind_mq(nl({st("ibm_mq", "constrained", tok)}))) == res("constrained", tok));
    CHECK(show(bind_mq(nl({st("ibm_mq", "constrained", tok), "garbage"}))) == res("constrained", tok));
    CHECK(show(bind_mq(crlf(nl({st("ibm_mq", "constrained", tok), kMqRow})))) ==
          res("constrained", tok));
    // row shape: only exactly six tokens with this action's tag are rows
    const std::string r = kMqRow;
    CHECK(bind_mq(nl({st("ibm_mq", "supported", "-"), r + "|extra"})).entries.empty()); // 7 tokens
    CHECK(bind_mq(nl({st("ibm_mq", "supported", "-"), r.substr(0, r.rfind('|'))})).entries.empty()); // 5
    CHECK(bind_mq(nl({st("ibm_mq", "supported", "-"), "oracle" + r.substr(6)})).entries.empty());
    // over-wide rows (more than the splitter's ten tokens) are rejected, never truncated
    CHECK(bind_mq(nl({st("ibm_mq", "supported", "-"), r + "|1|2|3|4|5|6|7"})).entries.empty());
}

TEST_CASE("collector: middleware.ibm_mq publishes its mapped fields; a constrained one is status-only",
          "[sync][collector][middleware]") {
    SECTION("a supported answer publishes IBM MQ with source middleware.ibm_mq") {
        fake_windows();
        g_fake[5].out["ibm_mq"] = nl({st("ibm_mq", "supported", "-"), kMqRow});
        const auto got = collect_with(with_middleware());
        REQUIRE(got.has_value());
        CHECK(count_source(got->first, "middleware.ibm_mq") == 1);
        CHECK(count_source(got->first, "msi_packages.list_inventory") > 0);
        for (const auto& rec : plus_records(got->first)) {
            const auto f = fields_of(rec);
            if (f[15] != "middleware.ibm_mq")
                continue;
            CHECK(f[0] == "IBM MQ");
            CHECK(f[1] == "9.4.5");
            CHECK(f[2] == "IBM");
            CHECK(f[4] == "app");
            CHECK(f[5] == "ibm_mq");
        }
    }
    SECTION("a constrained answer is status-only: no middleware rows, the rest unchanged") {
        fake_windows();
        const auto baseline = collect_with(with_middleware());
        REQUIRE(baseline.has_value());
        g_fake[5].out["ibm_mq"] = nl({st("ibm_mq", "constrained", "linux:middleware:mqinst_ini:permission_denied"),
                                      kMqRow});
        g_fake[5].result_status["ibm_mq"] = {YUZU_RESULT_STATUS_CONSTRAINED,
                                             YUZU_RESULT_COMPLETENESS_PARTIAL,
                                             "linux:middleware:mqinst_ini:permission_denied"};
        const auto got = collect_with(with_middleware());
        REQUIRE(got.has_value());
        CHECK(count_source(got->first, "middleware.ibm_mq") == 0);
        const auto secs = sections_of(got->first);
        const V3Sec* mq = find_sec(secs, "middleware.ibm_mq");
        REQUIRE(mq != nullptr);
        CHECK(mq->status == "constrained");
        CHECK(mq->token == "linux:middleware:mqinst_ini:permission_denied");
        // The other facets are byte-identical to a run where middleware answered nothing.
        for (const char* f : {"installed_apps.list_inventory", "msi_packages.list_inventory"})
            CHECK(section_hashes_of(got->first).at(f) == section_hashes_of(baseline->first).at(f));
    }
    SECTION("an unsupported answer is not_collected and contributes nothing") {
        fake_windows();
        g_fake[5].out["ibm_mq"] = nl({st("ibm_mq", "unsupported", "macos:planned")});
        const auto got = collect_with(with_middleware());
        REQUIRE(got.has_value());
        CHECK(count_source(got->first, "middleware.ibm_mq") == 0);
        CHECK(find_sec(sections_of(got->first), "middleware.ibm_mq")->status == "not_collected");
    }
    SECTION("a failing source beside a healthy middleware costs only itself") {
        fake_windows();
        g_fake[5].out["ibm_mq"] = nl({st("ibm_mq", "supported", "-"), kMqRow});
        g_fake[3].out["list_inventory"] = "status|list_inventory|constrained|windows:msi_enum:5\n";
        const auto got = collect_with(with_middleware());
        REQUIRE(got.has_value());
        const auto secs = sections_of(got->first);
        CHECK(find_sec(secs, "msi_packages.list_inventory")->status == "constrained");
        CHECK(find_sec(secs, "msi_packages.list_inventory")->token == "windows:msi_enum:5");
        CHECK(find_sec(secs, "middleware.ibm_mq")->status == "full");
        CHECK(count_source(got->first, "middleware.ibm_mq") == 1);
    }
    SECTION("a malformed middleware status is constrained bad_status") {
        fake_windows();
        g_fake[5].out["ibm_mq"] = nl({kMqRow}); // no status row
        const auto s = section_of(with_middleware(), "middleware.ibm_mq");
        REQUIRE(s.has_value());
        CHECK(s->status == "constrained");
        CHECK(s->token == "bad_status");
    }
    SECTION("a middleware rc != 0 is constrained rc=1") {
        fake_windows();
        g_fake[5].out["ibm_mq"] = nl({st("ibm_mq", "supported", "-")});
        g_fake[5].rc["ibm_mq"] = 1;
        const auto s = section_of(with_middleware(), "middleware.ibm_mq");
        REQUIRE(s.has_value());
        CHECK(s->status == "constrained");
        CHECK(s->token == "rc=1");
    }
}

TEST_CASE("collector: populated -> constrained -> recovered middleware passes (one source, acked)",
          "[sync][collector][middleware]") {
    // Under v3 a constrained pass does not remove the rows: the facet's acked set is erased on the
    // status-only ack (the server keeps its rows, shown unconfirmed) and recovery sends a FULL
    // section that re-confirms them.
    fake_windows();
    Collector c(with_middleware());
    const auto facet = std::string("middleware.ibm_mq");
    // By value: the section vector is a temporary, so a returned pointer into it would dangle.
    const auto sec_of = [&](const std::string& blob) {
        const auto secs = sections_of(blob);
        const V3Sec* s = find_sec(secs, facet);
        return s ? std::optional<V3Sec>(*s) : std::nullopt;
    };

    g_fake[5].out["ibm_mq"] = nl({st("ibm_mq", "supported", "-"), kMqRow});
    const auto c1 = c.collect_forced();
    REQUIRE(c1.has_value());
    REQUIRE(sec_of(c1->first).has_value());
    CHECK(sec_of(c1->first)->status == "full");
    CHECK(sec_of(c1->first)->adds.size() == 1);
    c.ack();

    c.pass_cooldown();
    g_fake[5].out["ibm_mq"] =
        nl({st("ibm_mq", "constrained", "linux:middleware:mqinst_ini:permission_denied")});
    const auto c2 = c.collect();
    REQUIRE(c2.has_value());
    REQUIRE(sec_of(c2->first).has_value());
    CHECK(sec_of(c2->first)->status == "constrained");
    CHECK(count_source(c2->first, "middleware.ibm_mq") == 0);
    CHECK(c2->second != c1->second); // the facet left the held set
    c.ack();

    c.pass_cooldown();
    g_fake[5].out["ibm_mq"] = nl({st("ibm_mq", "supported", "-"), kMqRow});
    const auto c3 = c.collect();
    REQUIRE(c3.has_value());
    REQUIRE(sec_of(c3->first).has_value());
    CHECK(sec_of(c3->first)->status == "full"); // never a delta after a status-only ack
    CHECK(sec_of(c3->first)->base.empty());
    CHECK(c3->second == c1->second);            // held again: the same report hash
}

// --- the REAL runner's output through the collector (data faults keep their siblings) ---

namespace {
namespace mwr = yuzu::middleware;

/// A minimal in-memory Fs for the generic middleware runner: one scripted read of the enumerator
/// file, every installation directory absent (versions stay `-`: this case is about rows, not
/// versions).
struct MwFakeFs {
    mwr::Read ini;
    mwr::Read read_abs(std::string_view, std::size_t) { return ini; }
    mwr::Listing list_under(std::string_view, std::string_view) {
        return mwr::Listing{{}, false, false, mwr::Read::Outcome::absent};
    }
    bool exhausted() const { return false; }
    std::string_view os() const { return "linux"; }
};

/// What the real ibm_mq Linux leg writes for `fs`: the composed rows (status row first), one per line.
std::string run_ibm_mq(MwFakeFs& fs) {
    const mwr::Product& p = *mwr::find_product("ibm_mq");
    yuzu::shared::ConstraintAccumulator acc;
    auto budget = mwr::make_row_budget();
    const auto data = mwr::run_leg(p, p.linux, fs, acc, budget,
                                   [](std::string_view, std::string_view, mwr::ItemReason,
                                      std::string_view) {});
    std::string out;
    for (const auto& row : mwr::compose_output(p.id, data, acc))
        out += row + "\n";
    return out;
}

constexpr const char* kBrokenStanza = "Installation:\n   Name=Broken\n";
constexpr const char* kGoodStanza = "Installation:\n   Name=Installation1\n   FilePath=/opt/mqm\n";
} // namespace

TEST_CASE("collector: a malformed mqinst.ini stanza beside a valid one still publishes IBM MQ",
          "[sync][collector][middleware]") {
    fake_windows();
    const std::string denied = "linux:middleware:mqinst_ini:permission_denied";

    SECTION("a dropped stanza and a valid sibling: supported, the sibling's row is published") {
        MwFakeFs fs;
        fs.ini = {mwr::Read::Outcome::ok, std::string{kBrokenStanza} + kGoodStanza};
        const std::string out = run_ibm_mq(fs);
        REQUIRE(out.starts_with("status|ibm_mq|supported|-\n"));
        // the adapter keeps the answer (supported) and maps the one row
        CHECK(show(bind_mq(out)) == res("ok", "", {entry_of("IBM MQ", "", "IBM", "app", "ibm_mq")}));

        g_fake[5].out["ibm_mq"] = out; // no typed status: the leg declares OK/FULL
        const auto got = collect_with(with_middleware());
        REQUIRE(got.has_value());
        CHECK(count_source(got->first, "middleware.ibm_mq") == 1);
    }
    SECTION("every stanza dropped: constrained, malformed (never an empty supported)") {
        MwFakeFs fs;
        fs.ini = {mwr::Read::Outcome::ok, kBrokenStanza};
        const std::string out = run_ibm_mq(fs);
        const std::string token = "linux:middleware:mqinst_ini:malformed";
        REQUIRE(out == "status|ibm_mq|constrained|" + token + "\n");
        CHECK(show(bind_mq(out)) == res("constrained", token));

        g_fake[5].out["ibm_mq"] = out;
        g_fake[5].result_status["ibm_mq"] = {YUZU_RESULT_STATUS_CONSTRAINED,
                                             YUZU_RESULT_COMPLETENESS_PARTIAL, token};
        const auto got = collect_with(with_middleware());
        REQUIRE(got.has_value());
        CHECK(count_source(got->first, "middleware.ibm_mq") == 0);
        CHECK(find_sec(sections_of(got->first), "middleware.ibm_mq")->status == "constrained");
    }
    SECTION("positive control: a permission fault on the same file is status-only too") {
        MwFakeFs fs;
        fs.ini = {mwr::Read::Outcome::denied, {}};
        const std::string out = run_ibm_mq(fs);
        REQUIRE(out == "status|ibm_mq|constrained|" + denied + "\n");
        CHECK(show(bind_mq(out)) == res("constrained", denied));

        g_fake[5].out["ibm_mq"] = out;
        g_fake[5].result_status["ibm_mq"] = {YUZU_RESULT_STATUS_CONSTRAINED,
                                             YUZU_RESULT_COMPLETENESS_PARTIAL, denied};
        const auto got = collect_with(with_middleware());
        REQUIRE(got.has_value());
        CHECK(count_source(got->first, "middleware.ibm_mq") == 0);
        CHECK(find_sec(sections_of(got->first), "middleware.ibm_mq")->status == "constrained");
    }
}

TEST_CASE("middleware adapter: the leg's own escaped rows round-trip through the adapter",
          "[sync][parse][adapter][middleware]") {
    // mw::format_row (the leg) and the collector's escape-aware split are two implementations of one
    // grammar. A pipe in the installation name or path must leave the row six fields wide, so the
    // entry is the one a plain name and path would give. Hand-written escaped literals (the case
    // above) cannot catch the leg's writer drifting from the collector's reader.
    const std::string plain = mwr::format_row("ibm_mq", "IBM MQ", "Installation1", "9.4.5", "/opt/mqm", "");
    const std::string piped = mwr::format_row("ibm_mq", "IBM MQ", "Inst|1", "9.4.5", "/opt/mq|east", "");
    const std::string tricky = mwr::format_row("ibm_mq", "IBM MQ", "a\\|b", "9.4.5", "C:\\mq\\|x", "");
    REQUIRE(piped.find("\\|") != std::string::npos); // the pipe really was escaped on the wire
    const AdaptedRows want = bind_mq(nl({st("ibm_mq", "supported", "-"), plain}));
    REQUIRE(want.entries.size() == 1);
    for (const std::string* row : {&piped, &tricky}) {
        CAPTURE(*row);
        const AdaptedRows got = bind_mq(nl({st("ibm_mq", "supported", "-"), *row}));
        CHECK(show(got) == show(want));
    }
}

TEST_CASE("middleware adapter and collector: a leg row built from NUL-bearing installer text still maps",
          "[sync][parse][adapter][collector][middleware]") {
    // mw::format_row scrubs a NUL to '?' (scrub_wire_bytes), so the row reaches the collector whole.
    // Unscrubbed, the plugin ABI's C string would end the row at the NUL while the status row stays
    // `supported`; the adapter then rejects the short row and the source's stored rows are erased.
    const std::string row = mwr::format_row("ibm_mq", "IBM MQ", std::string{"In\0st", 5}, "9.4.5",
                                            std::string{"/opt/m\0qm", 9}, "");
    REQUIRE(row.find('\0') == std::string::npos);
    const std::string out = nl({st("ibm_mq", "supported", "-"), row});
    CHECK(show(bind_mq(out)) == res("ok", "", {entry_of("IBM MQ", "9.4.5", "IBM", "app", "ibm_mq")}));

    fake_windows();
    g_fake[5].out["ibm_mq"] = out;
    const auto got = collect_with(with_middleware());
    REQUIRE(got.has_value());
    CHECK(count_source(got->first, "middleware.ibm_mq") == 1);
}

TEST_CASE("collector: one constrained source does not touch the other",
          "[sync][collector][runtimes][middleware]") {
    // python and ibm_mq are each their own section: constraining one leaves the other's rows in
    // the blob, in both directions.
    const std::string python_row = "python|cpython|3.13.1|/Library/Frameworks/Python.framework/Versions/3.13|org.python.python";
    const std::string tok = "linux:middleware:mqinst_ini:permission_denied";
    const auto constrain = [](std::size_t slot, const char* action, const std::string& token) {
        g_fake[slot].result_status[action] = {YUZU_RESULT_STATUS_CONSTRAINED,
                                              YUZU_RESULT_COMPLETENESS_PARTIAL, token};
    };

    SECTION("python constrained, ibm_mq kept") {
        fake_mac();
        g_fake[4].out["python"] = nl({st("python", "constrained", "linux:runtimes:permission_denied"), python_row});
        constrain(4, "python", "linux:runtimes:permission_denied");
        g_fake[5].out["ibm_mq"] = nl({st("ibm_mq", "supported", "-"), kMqRow});
        const auto got = collect_with(with_middleware());
        REQUIRE(got.has_value());
        CHECK(count_source(got->first, "runtimes.python") == 0);
        CHECK(count_source(got->first, "middleware.ibm_mq") == 1);
    }
    SECTION("ibm_mq constrained, python kept") {
        fake_mac();
        g_fake[4].out["python"] = nl({supported_status("python"), python_row});
        g_fake[5].out["ibm_mq"] = nl({st("ibm_mq", "constrained", tok), kMqRow});
        constrain(5, "ibm_mq", tok);
        const auto got = collect_with(with_middleware());
        REQUIRE(got.has_value());
        CHECK(count_source(got->first, "runtimes.python") == 1);
        CHECK(count_source(got->first, "middleware.ibm_mq") == 0);
    }
}

// --- runtimes dotnet / jvm adapters (SAM-32) ---

TEST_CASE("runtimes dotnet and jvm adapters: a constrained answer contributes no rows",
          "[sync][parse][adapter][runtimes][collector]") {
    using Status = AdaptedRows::Status;
    const std::string tok = "windows:runtimes:jvm:release_unreadable";
    // Constrained WITH a row: the row is NOT taken (a status-only section; the server keeps the
    // stored rows and reads them unconfirmed).
    CHECK(show(parse_runtimes_jvm_output(
              nl({st("jvm", "constrained", tok), "jvm|jdk|17|/x|Acme"}))) == res("constrained", tok));
    CHECK(show(parse_runtimes_dotnet_output(
              nl({st("dotnet", "constrained", tok), "dotnet|runtime|8.0.1|/p|Microsoft"}))) ==
          res("constrained", tok));
    for (const char* a : {"jvm", "dotnet"}) {
        const auto parse = std::string(a) == "jvm" ? parse_runtimes_jvm_output
                                                   : parse_runtimes_dotnet_output;
        for (const auto& out : {nl({st(a, "constrained", tok)}),
                                nl({st(a, "constrained", tok), "garbage|row"})}) {
            const auto r = parse(out);
            CHECK(r.status == Status::constrained);
            CHECK(r.entries.empty());
            CHECK(r.reason == tok);
        }
    }
}

TEST_CASE("collector: a constrained dotnet/jvm answer is status-only, with or without a row",
          "[sync][collector][runtimes]") {
    // The real leg types the answer CONSTRAINED + PARTIAL.
    const auto constrain_leg = [](const char* action) {
        g_fake[4].result_status[action] = {YUZU_RESULT_STATUS_CONSTRAINED,
                                           YUZU_RESULT_COMPLETENESS_PARTIAL, "tok"};
    };
    struct Leg {
        const char* a;
        const char* row;
        const char* src_name;
    };
    const Leg legs[] = {
        {"dotnet", "dotnet|runtime|8.0.33|C:/Program Files/dotnet/|Microsoft", "runtimes.dotnet"},
        {"jvm", "jvm|jdk|21.0.12.1|C:/Program Files/Microsoft/jdk/|Microsoft", "runtimes.jvm"}};
    for (const auto& leg : legs) {
        const char* const a = leg.a;
        const char* const row = leg.row;
        INFO(a);
        for (const bool with_row : {true, false}) {
            SECTION(std::string(a) + (with_row ? " constrained with a row" : " constrained with no row")) {
                fake_mac();
                g_fake[4].out[a] = with_row ? nl({st(a, "constrained", "tok"), row})
                                            : nl({st(a, "constrained", "tok")});
                constrain_leg(a);
                const auto got = collect_with(all_plugins());
                REQUIRE(got.has_value());
                CHECK(count_source(got->first, leg.src_name) == 0);
                const auto secs = sections_of(got->first);
                const auto* sec = find_sec(secs, leg.src_name);
                REQUIRE(sec != nullptr);
                CHECK(sec->status == "constrained");
                CHECK(sec->token == "tok");
                CHECK(find_sec(secs, "installed_apps.list_inventory")->status == "full");
            }
        }
    }
}

TEST_CASE("runtimes dotnet adapter: rows from all three OS legs map to .NET / app / dotnet",
          "[sync][parse][adapter][runtimes]") {
    using Status = AdaptedRows::Status;
    // Windows rows from the kingsley capture (registry runtime rows), a Windows .NET Framework and SDK
    // row (flavours netfx / sdk; no SDK was installed on the host, so those two are synthetic), a
    // Linux directory-walk row (flavour core, vendor `-`) and a macOS Microsoft-installer row.
    const auto r = parse_runtimes_dotnet_output(
        nl({"status|dotnet|supported|-",
            "dotnet|runtime|8.0.33|C:/Program Files/dotnet/|Microsoft",
            "dotnet|runtime|9.0.22|C:/Program Files/dotnet/|Microsoft",
            "dotnet|sdk|9.0.100|C:/Program Files/dotnet/|Microsoft",
            "dotnet|netfx|4.8.1|-|Microsoft",
            "dotnet|core|8.0.31|/usr/share/dotnet/shared/Microsoft.NETCore.App/8.0.31|-",
            "dotnet|sdk|8.0.404|/usr/local/share/dotnet/sdk/8.0.404|-",
            "dotnet|unmodelled|7.0.1|/usr/share/dotnet/shared/Other.App/7.0.1|-",
            "dotnet|runtime|-|-|-"}));
    REQUIRE(r.status == Status::ok);
    CHECK(show(r) ==
          res("ok", "",
              {entry_of(".NET Runtime", "8.0.33", "Microsoft", "app", "dotnet"),
               entry_of(".NET Runtime", "9.0.22", "Microsoft", "app", "dotnet"),
               entry_of(".NET SDK", "9.0.100", "Microsoft", "app", "dotnet"),
               entry_of(".NET Framework", "4.8.1", "Microsoft", "app", "dotnet"),
               entry_of(".NET Runtime", "8.0.31", "Microsoft", "app", "dotnet"),
               entry_of(".NET SDK", "8.0.404", "Microsoft", "app", "dotnet"),
               entry_of(".NET", "7.0.1", "Microsoft", "app", "dotnet"),
               entry_of(".NET Runtime", "", "Microsoft", "app", "dotnet")}));
}

TEST_CASE("runtimes jvm adapter: rows from all three OS legs map to Java / app / jvm",
          "[sync][parse][adapter][runtimes]") {
    using Status = AdaptedRows::Status;
    // The Microsoft row is the kingsley capture (release IMPLEMENTOR). The Temurin Windows row is
    // synthetic: its release file was not read in the capture, the vendor is the Uninstall publisher.
    // The Linux row is the measured Temurin container home; the macOS row is a fixture-tree shape
    // (no JDK is installed on the development Mac).
    const auto r = parse_runtimes_jvm_output(
        nl({"status|jvm|supported|-",
            "jvm|jdk|21.0.12.1|C:/Program Files/Microsoft/jdk-21.0.12.101-hotspot/|Microsoft",
            "jvm|jdk|21.0.13|C:/Program Files/Temurin/|Eclipse Adoptium",
            "jvm|jdk|17.0.20|/opt/java/openjdk|Eclipse Adoptium",
            "jvm|jre|11.0.2|/Library/Java/JavaVirtualMachines/x.jdk|Oracle Corporation",
            "jvm|unmodelled|-|/usr/lib/jvm/java-8-openjdk-amd64|-"}));
    REQUIRE(r.status == Status::ok);
    CHECK(show(r) ==
          res("ok", "",
              {entry_of("Java JDK", "21.0.12.1", "Microsoft", "app", "jvm"),
               entry_of("Java JDK", "21.0.13", "Eclipse Adoptium", "app", "jvm"),
               entry_of("Java JDK", "17.0.20", "Eclipse Adoptium", "app", "jvm"),
               entry_of("Java JRE", "11.0.2", "Oracle Corporation", "app", "jvm"),
               entry_of("Java", "", "", "app", "jvm")}));
}

TEST_CASE("runtimes dotnet and jvm adapters: producer rows round-trip; bad shapes and statuses",
          "[sync][parse][adapter][runtimes]") {
    using Status = AdaptedRows::Status;
    // A vendor with a literal pipe is escaped by the producer; width stays five logical fields.
    const auto row = yuzu::runtimes::format_runtime_row("jvm", "jdk", "17.0.1", "/opt/j", "A|B");
    REQUIRE(row == "jvm|jdk|17.0.1|/opt/j|A\\|B");
    const auto r = parse_runtimes_jvm_output(nl({"status|jvm|supported|-", row}));
    REQUIRE(r.status == Status::ok);
    REQUIRE(r.entries.size() == 1);
    CHECK(r.entries[0].version == "17.0.1");
    // malformed width and another action's tag are dropped, the status keeps the cycle ok
    const auto d = parse_runtimes_dotnet_output(
        nl({"status|dotnet|supported|-", "dotnet|runtime|8.0.1|/p", "jvm|jdk|17|/x|-",
            "dotnet|runtime|8.0.1|/p|Microsoft|extra"}));
    REQUIRE(d.status == Status::ok);
    CHECK(d.entries.empty());
    // status grammar: a status row for the wrong action fails; constrained contributes no rows
    // and surfaces its tokens as the reason (the collector sends a status-only section);
    // unsupported is skipped.
    CHECK(parse_runtimes_dotnet_output(nl({"status|jvm|supported|-"})).status ==
          Status::failed);
    CHECK(show(parse_runtimes_jvm_output(
              nl({"status|jvm|constrained|windows:runtimes:jvm_reg:access_denied",
                  "jvm|jdk|17|/x|Acme"}))) ==
          res("constrained", "windows:runtimes:jvm_reg:access_denied"));
    const auto u = parse_runtimes_dotnet_output(nl({"status|dotnet|unsupported|macos:planned"}));
    CHECK(u.status == Status::unsupported);
    CHECK(u.entries.empty());
}

// ============================================================================
// pkg_inventory Windows legs: chocolatey / winget / appx adapter arms
// ============================================================================

namespace {
std::string constrained_status(std::string_view action, std::string_view token) {
    return yuzu::shared::format_status_row(action, yuzu::shared::StatusLevel::constrained, token);
}
// The shapes the Windows leg emits (pkg_inventory_win_parsers.hpp), via the real row emitters.
std::string appx_row(std::string_view full_name, std::string_view version, std::string_view arch,
                     pkg::StoreState state = pkg::StoreState::active) {
    return pkg::format_store_row(pkg::Store::appx, full_name, version, "app", "", arch, "", state);
}
} // namespace

TEST_CASE("pkg_inventory store_packages adapter: appx rows map to {appx, app, name, version, arch}",
          "[sync][parse][adapter][windows]") {
    const auto r = parse_pkg_inventory_store_packages_output(
        nl({supported_status("store_packages"),
            appx_row("Microsoft.BingNews_4.1.24002.0_neutral_~_8wekyb3d8bbwe", "4.1.24002.0",
                     "neutral"),
            appx_row("Microsoft.DesktopAppInstaller_1.29.379.0_x64__8wekyb3d8bbwe", "1.29.379.0",
                     "x64"),
            // Removed from the set new profiles receive: seen, never collected.
            appx_row("Microsoft.Gone_1.0.0.0_x64__8wekyb3d8bbwe", "1.0.0.0", "x64",
                     pkg::StoreState::deprovisioned),
            // An unparsable key name: the row degrades to `-`, the entry keeps the whole key.
            appx_row("not-a-package-name", "", ""),
            // A snap row beside it still maps through its own arm.
            snap_store_row("btop", "1.4.7", "app", "1073")}));
    REQUIRE(r.status == Status::ok);
    REQUIRE(r.entries.size() == 4);
    CHECK(r.entries[0].name == "Microsoft.BingNews");
    CHECK(r.entries[0].ecosystem == "appx");
    CHECK(r.entries[0].kind == "app");
    CHECK(r.entries[0].version == "4.1.24002.0");
    CHECK(r.entries[0].arch == "neutral");
    CHECK(r.entries[0].release.empty());
    CHECK(r.entries[0].publisher.empty());
    CHECK(r.entries[1].name == "Microsoft.DesktopAppInstaller");
    CHECK(r.entries[1].arch == "x64");
    CHECK(r.entries[2].name == "not-a-package-name");
    CHECK(r.entries[2].version.empty());
    CHECK(r.entries[2].arch.empty());
    CHECK(r.entries[3].ecosystem == "snap");
    // A partial Appx roster would delete stored rows: a constrained answer fails the cycle.
    CHECK(parse_pkg_inventory_store_packages_output(
              nl({constrained_status("store_packages",
                                     "windows:pkg_inventory:appx_applications:access_denied"),
                  appx_row("Microsoft.BingNews_4.1.24002.0_neutral_~_8wekyb3d8bbwe", "4.1.24002.0",
                           "neutral")}))
              .status == Status::constrained);
    // Width guard (`!= 9`): this adapter splits on a bare `|` and never unescapes, so a key name
    // carrying pipes (each written `\|`) and a short row are dropped, never shifted. MUTATION:
    // without the guard the hostile name below (six pipes, the last segment `active`) puts
    // `active` at the state column and maps a bogus appx entry named `a\`; a short row would
    // read past its tokens. The well-formed sibling after them still maps.
    {
        const auto w = parse_pkg_inventory_store_packages_output(
            nl({supported_status("store_packages"),
                appx_row("We|ird_1.0.0.0_x64__8wekyb3d8bbwe", "1.0.0.0", "x64"),
                appx_row("a|b|c|d|e|f|active", "", ""),
                "package|appx|Short_1.0.0.0_x64__8wekyb3d8bbwe|1.0.0.0|app",
                appx_row("Microsoft.BingNews_4.1.24002.0_neutral_~_8wekyb3d8bbwe", "4.1.24002.0",
                         "neutral")}));
        REQUIRE(w.status == Status::ok);
        REQUIRE(w.entries.size() == 1);
        CHECK(w.entries[0].name == "Microsoft.BingNews");
    }
}

TEST_CASE("pkg_inventory packages adapter: chocolatey pkg rows map to {chocolatey, pkg}",
          "[sync][parse][adapter][windows]") {
    const auto r = parse_pkg_inventory_packages_output(
        nl({supported_status("packages"), "package|chocolatey|7zip|26.5.0|pkg",
            // nuspec unreadable: the version column is `-`, the entry's version stays empty
            "package|chocolatey|jq|-|pkg",
            pkg::format_package_row("wget", "1.24", pkg::PackageKind::formula),
            // an appx row has no business in `packages`: not counted, not mapped
            appx_row("X.Y_1.0.0.0_x64__8wekyb3d8bbwe", "1.0.0.0", "x64")}));
    REQUIRE(r.status == Status::ok);
    REQUIRE(r.entries.size() == 3);
    CHECK(r.entries[0].name == "7zip");
    CHECK(r.entries[0].ecosystem == "chocolatey");
    CHECK(r.entries[0].kind == "pkg");
    CHECK(r.entries[0].version == "26.5.0");
    CHECK(r.entries[1].name == "jq");
    CHECK(r.entries[1].version.empty());
    CHECK(r.entries[2].ecosystem == "brew");       // Homebrew is unchanged
    CHECK(r.entries[2].version == "1.24");
    // a constrained packages answer is status-only: no rows from an incomplete list
    CHECK(parse_pkg_inventory_packages_output(
              nl({constrained_status("packages", "windows:pkg_inventory:chocolatey_lib:entry_cap"),
                  "package|chocolatey|7zip|26.5.0|pkg"}))
              .status == Status::constrained);
    // Width guard (`!= 5`): an id carrying pipes (each written `\|`) and a short row (four tokens)
    // are dropped, never shifted. MUTATION: without the guard the second id below puts `pkg` at
    // the kind column and maps a shifted entry named `a\` with version `b\`; a short row would
    // read past its tokens. The well-formed sibling after them still maps.
    {
        const auto w = parse_pkg_inventory_packages_output(
            nl({supported_status("packages"),
                pkg::format_package_row("we|ird", "1.0", pkg::PackageKind::pkg, "chocolatey"),
                pkg::format_package_row("a|b|pkg", "1.0", pkg::PackageKind::pkg, "chocolatey"),
                "package|chocolatey|short|1.0", "package|chocolatey|7zip|26.5.0|pkg"}));
        REQUIRE(w.status == Status::ok);
        REQUIRE(w.entries.size() == 1);
        CHECK(w.entries[0].name == "7zip");
    }
}

TEST_CASE("pkg_inventory managers adapter: chocolatey and winget presence rows map",
          "[sync][parse][adapter][windows]") {
    const std::string choco =
        pkg::format_manager_row(pkg::Manager::chocolatey, pkg::Presence::present, "",
                                "C:\\ProgramData\\chocolatey", "lib_dirs=19", "");
    const std::string winget = pkg::format_manager_row(
        pkg::Manager::winget, pkg::Presence::present, "1.29.379.0",
        "C:\\Program Files\\WindowsApps\\Microsoft.DesktopAppInstaller_1.29.379.0_x64__8wekyb3d8bbwe",
        "", "");
    const std::string unavailable = pkg::format_manager_row(
        pkg::Manager::chocolatey, pkg::Presence::unavailable, "", "C:\\ProgramData\\chocolatey", "",
        "windows:pkg_inventory:chocolatey_lib:access_denied");
    const auto r = parse_pkg_inventory_managers_output(
        nl({supported_status("managers"), choco, winget, unavailable}));
    REQUIRE(r.status == Status::ok);
    REQUIRE(r.entries.size() == 2); // an unavailable row is not a presence row
    CHECK(r.entries[0].name == "chocolatey");
    CHECK(r.entries[0].ecosystem == "chocolatey");
    CHECK(r.entries[0].kind == "app");
    CHECK(r.entries[0].version.empty());
    CHECK(r.entries[1].name == "winget");
    CHECK(r.entries[1].ecosystem == "winget");
    CHECK(r.entries[1].version == "1.29.379.0");
    // Constrained with a present row seen: status-only, the row is not taken.
    const auto c = parse_pkg_inventory_managers_output(
        nl({constrained_status("managers", "windows:pkg_inventory:appx_applications:access_denied"),
            choco}));
    CHECK(c.status == Status::constrained);
    CHECK_FALSE(c.reason.empty());
    CHECK(c.entries.empty());
}

TEST_CASE("pkg_inventory adapters: the committed windows.txt sample round-trips through all three",
          "[sync][parse][adapter][windows]") {
    const auto m = parse_pkg_inventory_managers_output(
        capture_section("pkg_inventory", "windows.txt", "managers"));
    REQUIRE(m.status == Status::ok);
    REQUIRE(m.entries.size() == 2);
    CHECK(m.entries[0].ecosystem == "chocolatey");
    CHECK(m.entries[1].ecosystem == "winget");
    CHECK(m.entries[1].version == "2026.917.151.0");

    const auto p = parse_pkg_inventory_packages_output(
        capture_section("pkg_inventory", "windows.txt", "packages"));
    REQUIRE(p.status == Status::ok);
    CHECK(p.entries.size() == 18); // 19 lib directories, `chocolatey` has no loose nuspec
    for (const auto& e : p.entries) {
        CHECK(e.ecosystem == "chocolatey");
        CHECK(e.kind == "pkg");
        CHECK_FALSE(e.version.empty());
    }

    const auto s = parse_pkg_inventory_store_packages_output(
        capture_section("pkg_inventory", "windows.txt", "store_packages"));
    REQUIRE(s.status == Status::ok);
    // 119 captured Appx rows; the adapter keeps the 118 active ones and drops the 1 deprovisioned.
    CHECK(s.entries.size() == 118);
    for (const auto& e : s.entries) {
        CHECK(e.ecosystem == "appx");
        CHECK(e.kind == "app");
        CHECK_FALSE(e.version.empty());
        CHECK(e.name.find('_') == std::string::npos);
    }
}

// ---------------------------------------------------------------------------
// SAM-19: delay_max on request_now, source lists, maintenance windows, catch-up.
// ---------------------------------------------------------------------------

namespace {

// UTC as the "local" zone: deterministic and DST-free (the DST edges are pinned in
// test_sync_window.cpp). from_local normalises an out-of-range day like mktime does.
yuzu::agent::LocalClock utc_clock() {
    namespace c = std::chrono;
    yuzu::agent::LocalClock clock;
    clock.to_local = [](std::int64_t t) {
        const c::sys_seconds tp{c::seconds{t}};
        const c::sys_days d = c::floor<c::days>(tp);
        const c::year_month_day ymd{d};
        const c::hh_mm_ss<c::seconds> hms{tp - d};
        std::tm l{};
        l.tm_year = static_cast<int>(ymd.year()) - 1900;
        l.tm_mon = static_cast<int>(static_cast<unsigned>(ymd.month())) - 1;
        l.tm_mday = static_cast<int>(static_cast<unsigned>(ymd.day()));
        l.tm_hour = static_cast<int>(hms.hours().count());
        l.tm_min = static_cast<int>(hms.minutes().count());
        l.tm_sec = static_cast<int>(hms.seconds().count());
        return l;
    };
    clock.from_local = [](const std::tm& l) {
        const c::sys_days d = c::sys_days{c::year{l.tm_year + 1900} /
                                          c::month{static_cast<unsigned>(l.tm_mon + 1)} / 1} +
                              c::days{l.tm_mday - 1};
        return static_cast<std::int64_t>(
            c::duration_cast<c::seconds>(d.time_since_epoch() + c::hours{l.tm_hour} +
                                         c::minutes{l.tm_min} + c::seconds{l.tm_sec})
                .count());
    };
    return clock;
}

struct Sam19Rig {
    std::map<std::string, std::string> kv;
    int calls{0};
    bool last_had_blob{false};
    std::map<std::string, int> collects; // per source
    std::unique_ptr<SyncScheduler> sched;

    Sam19Rig() { reset_scheduler(); }

    void reset_scheduler() { // a "restart": new scheduler over the same persisted KV
        sched = std::make_unique<SyncScheduler>(
            "agent-sam19",
            [this](const std::string& k) {
                auto it = kv.find(k);
                return it == kv.end() ? std::string{} : it->second;
            },
            [this](const std::string& k, const std::string& v) { kv[k] = v; },
            [this](const std::vector<std::pair<std::string, std::string>>&,
                   const std::vector<std::pair<std::string, std::string>>& blobs)
                -> std::optional<std::vector<std::string>> {
                ++calls;
                last_had_blob = !blobs.empty();
                return std::vector<std::string>{};
            },
            utc_clock());
    }

    void add(const std::string& name, std::optional<yuzu::agent::SyncWindow> window = {},
             bool skips = false) {
        SyncSource src;
        src.name = name;
        src.interval = std::chrono::seconds{86400};
        src.window = window;
        src.skip_backoff = skips;
        src.collect = [this, name, skips]() -> std::optional<std::pair<std::string, std::string>> {
            ++collects[name];
            if (skips)
                return std::nullopt;
            return std::make_pair(std::string{"blob"}, std::string{"hash"});
        };
        sched->add_source(src);
    }

    std::int64_t next_fire(const std::string& name) const {
        return std::stoll(kv.at("sync." + name + ".next_fire"));
    }
};

constexpr std::int64_t kNoon = 1'781'092'800; // 2026-06-10 12:00:00Z
int utc_minutes(std::int64_t t) {
    const auto l = utc_clock().to_local(t);
    return l.tm_hour * 60 + l.tm_min;
}

} // namespace

TEST_CASE("SAM-19: request_now(delay_max) arms a stable spread and fires in a later tick",
          "[sync][scheduler][sam19]") {
    Sam19Rig r;
    r.add("a");
    r.sched->tick(kNoon);
    r.sched->tick(kNoon + 700); // first send
    REQUIRE(r.calls == 1);

    const std::int64_t t0 = kNoon + 5000;
    auto armed = r.sched->request_now("a", std::chrono::seconds{600});
    REQUIRE(armed == std::vector<std::string>{"a"});
    r.sched->tick(t0);
    const std::int64_t due = r.next_fire("a");
    REQUIRE(due > t0); // this agent's offset is non-zero, so it does not fire in the same tick
    REQUIRE(due < t0 + 600);
    CHECK(r.calls == 1);
    CHECK(r.kv.at("sync.a.force_full") == "1");

    r.sched->tick(due);
    CHECK(r.calls == 2);
    CHECK(r.last_had_blob); // force_full carried through the delayed path

    // Stable: the same request a day later spreads by the same offset.
    const std::int64_t t1 = due + 86400;
    (void)r.sched->request_now("a", std::chrono::seconds{600});
    r.sched->tick(t1);
    CHECK(r.next_fire("a") - t1 == due - t0);
}

TEST_CASE("SAM-19: a source requested twice keeps the smaller delay", "[sync][scheduler][sam19]") {
    for (bool delayed_first : {true, false}) {
        Sam19Rig r;
        r.add("a");
        r.sched->tick(kNoon);
        r.sched->tick(kNoon + 700);
        REQUIRE(r.calls == 1);
        if (delayed_first) {
            (void)r.sched->request_now("a", std::chrono::seconds{600});
            (void)r.sched->request_now("a");
        } else {
            (void)r.sched->request_now("a");
            (void)r.sched->request_now("a", std::chrono::seconds{600});
        }
        r.sched->tick(kNoon + 5000);
        INFO("delayed_first=" << delayed_first);
        CHECK(r.calls == 2); // immediate wins in both orders
    }
}

TEST_CASE("SAM-19: request_now takes a source list, all-or-nothing", "[sync][scheduler][sam19]") {
    Sam19Rig r;
    r.add("a");
    r.add("b");
    r.add("c");
    r.sched->tick(kNoon);
    r.sched->tick(kNoon + 700); // all three first-sent in one batch
    REQUIRE(r.calls == 1);
    const auto before = r.collects;

    SECTION("a list arms each name, reported in registration order") {
        auto armed = r.sched->request_now("c,a");
        CHECK(armed == std::vector<std::string>{"a", "c"});
        r.sched->tick(kNoon + 5000);
        CHECK(r.collects["a"] == before.at("a") + 1);
        CHECK(r.collects["c"] == before.at("c") + 1);
        CHECK(r.collects["b"] == before.at("b"));
    }
    SECTION("one unknown name arms nothing and returns empty") {
        CHECK(r.sched->request_now("a,zzz").empty());
        CHECK(r.sched->request_now("zzz,a").empty());
        CHECK(r.sched->request_now("a,").empty());
        CHECK(r.sched->request_now(",a").empty());
        CHECK(r.sched->request_now("").empty());
        r.sched->tick(kNoon + 5000);
        CHECK(r.collects == before);
    }
    SECTION("a duplicated name is armed once") {
        CHECK(r.sched->request_now("a,a") == std::vector<std::string>{"a"});
    }
}

TEST_CASE("SAM-19: a windowed source lands every sync inside its window",
          "[sync][scheduler][sam19]") {
    Sam19Rig r;
    r.add("w", yuzu::agent::SyncWindow{60, 300});
    r.sched->tick(kNoon);
    r.sched->tick(kNoon + 700); // first send at 12:11
    REQUIRE(r.calls == 1);
    const std::int64_t first = r.next_fire("w");
    CHECK(first > kNoon + 700);
    CHECK(first <= kNoon + 700 + 86400);
    CHECK(utc_minutes(first) >= 60);
    CHECK(utc_minutes(first) < 300);

    r.sched->tick(first - 1); // not before the window moment
    CHECK(r.calls == 1);
    r.sched->tick(first);
    CHECK(r.calls == 2);
    const std::int64_t second = r.next_fire("w");
    CHECK(second - first == 86400); // the same moment tomorrow
}

TEST_CASE("SAM-19: a windowed source's skip ladder is capped at the window fire",
          "[sync][scheduler][sam19]") {
    Sam19Rig r;
    const std::int64_t now = kNoon + 10 * 3600; // 22:00Z
    r.kv["sync.w.next_fire"] = std::to_string(now);
    r.kv["sync.w.skip_streak"] = "3"; // the next skip is streak 4: a plain 8 h delay = 06:00
    r.kv["sync.w.last_skip"] = "x";
    r.add("w", yuzu::agent::SyncWindow{60, 300}, /*skips=*/true);
    r.sched->tick(now);
    REQUIRE(r.collects["w"] == 1);
    const std::int64_t nf = r.next_fire("w");
    CHECK(nf >= now + 3 * 3600); // not before 01:00
    CHECK(nf < now + 7 * 3600);  // capped under the 06:00 an 8 h backoff would give
    CHECK(utc_minutes(nf) >= 60);
    CHECK(utc_minutes(nf) < 300);
}

TEST_CASE("SAM-19: a source without a window keeps its phase-slot cadence",
          "[sync][scheduler][sam19]") {
    Sam19Rig r;
    r.add("p");
    r.sched->tick(kNoon);
    r.sched->tick(kNoon + 700);
    REQUIRE(r.calls == 1);
    const std::int64_t first = r.next_fire("p");
    CHECK(first > kNoon + 700);
    CHECK(first <= kNoon + 700 + 86400);
    r.sched->tick(first);
    CHECK(r.next_fire("p") - first == 86400); // slot-aligned: exactly one interval on
}

TEST_CASE("SAM-19: an overdue source is spread on restart and on resume, not fired at once",
          "[sync][scheduler][sam19]") {
    const std::int64_t later = kNoon + 3 * 86400;
    SECTION("restart: a fresh scheduler over state persisted days ago") {
        Sam19Rig r;
        r.add("a");
        r.sched->tick(kNoon);
        r.sched->tick(kNoon + 700);
        REQUIRE(r.calls == 1);

        r.reset_scheduler();
        r.add("a");
        r.sched->tick(later);
        CHECK(r.calls == 1);
        CHECK(r.next_fire("a") >= later);
        CHECK(r.next_fire("a") < later + SyncScheduler::kCatchUpWindow.count());
        r.sched->tick(r.next_fire("a"));
        CHECK(r.calls == 2);
    }
    SECTION("resume: the same scheduler ticked far past next_fire") {
        Sam19Rig r;
        r.add("a");
        r.sched->tick(kNoon);
        r.sched->tick(kNoon + 700);
        REQUIRE(r.calls == 1);

        r.sched->tick(later);
        CHECK(r.calls == 1);
        CHECK(r.next_fire("a") >= later);
        CHECK(r.next_fire("a") < later + SyncScheduler::kCatchUpWindow.count());
        r.sched->tick(r.next_fire("a"));
        CHECK(r.calls == 2);
    }
}

TEST_CASE("SAM-19: a delayed request_now still pending at a restart is re-armed by the catch-up "
          "spread and still sends a full report",
          "[sync][scheduler][sam19]") {
    Sam19Rig r;
    r.add("a");
    r.sched->tick(kNoon);
    r.sched->tick(kNoon + 700); // first send
    REQUIRE(r.calls == 1);

    const std::int64_t t0 = kNoon + 5000;
    REQUIRE(r.sched->request_now("a", std::chrono::seconds{600}) == std::vector<std::string>{"a"});
    r.sched->tick(t0); // persists the arm: next_fire in (t0, t0 + 600), force_full = 1
    const std::int64_t armed = r.next_fire("a");
    REQUIRE(armed > t0);
    REQUIRE(r.kv.at("sync.a.force_full") == "1");

    // The agent is back more than one clamped sleep after the armed moment.
    r.reset_scheduler();
    r.add("a");
    const std::int64_t reboot = armed + SyncScheduler::kMaxTickSeconds.count() + 1;
    r.sched->tick(reboot);
    CHECK(r.calls == 1); // not fired at once
    const std::int64_t rearmed = r.next_fire("a");
    CHECK(rearmed >= reboot); // the catch-up spread replaced the request's offset
    CHECK(rearmed < reboot + SyncScheduler::kCatchUpWindow.count());
    CHECK(r.kv.at("sync.a.force_full") == "1");

    r.last_had_blob = false; // an unforced second send would be hash-only (same hash, < 7 d)
    r.sched->tick(rearmed);
    CHECK(r.calls == 2);
    CHECK(r.last_had_blob); // force_full survived the restart and the re-arm
}

TEST_CASE("SAM-19: a persisted next_fire the agent could not have written is re-armed, not trusted",
          "[sync][scheduler][sam19]") {
    // A clock stepped back, a VM restore, or a corrupt KV value: the schedule is far in the
    // future (or saturated by strtoll) and, left alone, would stall the source until the wall
    // clock caught up.
    auto persist = [](Sam19Rig& r, const std::string& next_fire) {
        r.kv["sync.a.next_fire"] = next_fire;
        r.kv["sync.a.last_hash"] = "hash";
        r.kv["sync.a.last_full"] = std::to_string(kNoon);
        r.kv["sync.a.force_full"] = "0";
    };

    SECTION("a far-future next_fire is re-armed inside the catch-up window") {
        for (const std::string& far : {std::to_string(kNoon + 10 * 86400),
                                       std::to_string(kNoon + 2 * 86400 + 1)}) {
            Sam19Rig r;
            persist(r, far);
            r.add("a");
            r.sched->tick(kNoon);
            INFO("persisted next_fire=" << far);
            CHECK(r.calls == 0); // not at once
            CHECK(r.next_fire("a") >= kNoon);
            CHECK(r.next_fire("a") < kNoon + SyncScheduler::kCatchUpWindow.count());
            CHECK(r.kv.at("sync.a.last_hash") == "hash"); // only the schedule was corrected
            CHECK(r.kv.at("sync.a.force_full") == "0");

            r.sched->tick(r.next_fire("a")); // and it syncs once the spread offset passes
            CHECK(r.calls == 1);
            CHECK_FALSE(r.last_had_blob); // hash-only: unchanged, inside the weekly floor
        }
    }
    SECTION("a saturated value (strtoll clamps to LLONG_MIN / LLONG_MAX) does not overflow") {
        for (const char* saturated : {"-9223372036854775808", "9223372036854775807",
                                      "99999999999999999999", "-99999999999999999999"}) {
            Sam19Rig r;
            persist(r, saturated);
            r.add("a");
            r.sched->tick(kNoon);
            INFO("persisted next_fire=" << saturated);
            CHECK(r.calls == 0);
            CHECK(r.next_fire("a") >= kNoon);
            CHECK(r.next_fire("a") < kNoon + SyncScheduler::kCatchUpWindow.count());
        }
    }
    SECTION("a normally armed next_fire a day ahead is left alone") {
        Sam19Rig r;
        const std::int64_t tomorrow = kNoon + 86400;
        persist(r, std::to_string(tomorrow));
        r.add("a");
        r.sched->tick(kNoon);
        CHECK(r.calls == 0);
        CHECK(r.next_fire("a") == tomorrow); // not rewritten
    }
}

TEST_CASE("SAM-19: a repeated delayed request never pushes an earlier armed fire later",
          "[sync][scheduler][sam19]") {
    const std::int64_t t0 = kNoon + 5000;
    constexpr std::chrono::seconds kDelay{86400};

    // Persist `persisted_next_fire`, request a kDelay-delayed sync of "a" and run one tick at t0.
    auto request_at = [&](Sam19Rig& r, std::int64_t persisted_next_fire) {
        r.kv["sync.a.next_fire"] = std::to_string(persisted_next_fire);
        r.add("a");
        REQUIRE(r.sched->request_now("a", kDelay) == std::vector<std::string>{"a"});
        r.sched->tick(t0);
    };

    // This agent's stable offset for a delay of kDelay: a past next_fire is replaced by it.
    std::int64_t offset = 0;
    {
        Sam19Rig probe;
        request_at(probe, t0 - 100);
        offset = probe.next_fire("a") - t0;
    }
    REQUIRE(offset > 2);
    REQUIRE(offset < kDelay.count());

    SECTION("a future fire already sooner than the offset is kept, and the sync is still forced full") {
        Sam19Rig r;
        const std::int64_t sooner = t0 + offset / 2; // e.g. a skip-ladder retry
        request_at(r, sooner);
        CHECK(r.next_fire("a") == sooner);
        CHECK(r.kv.at("sync.a.force_full") == "1");
        CHECK(r.calls == 0);
    }
    SECTION("a future fire later than the offset is pulled earlier to it") {
        Sam19Rig r;
        request_at(r, t0 + kDelay.count() + offset); // inside the two-day sanity bound
        CHECK(r.next_fire("a") == t0 + offset);
        CHECK(r.kv.at("sync.a.force_full") == "1");
    }
    SECTION("a past fire is replaced by the offset, not kept") {
        Sam19Rig r;
        request_at(r, t0 - 100); // due but not yet sent, within one clamped sleep
        CHECK(r.next_fire("a") == t0 + offset);
        CHECK(r.kv.at("sync.a.force_full") == "1");
        CHECK(r.calls == 0);
    }
}

// --- SAM-41: a non-empty publisher on every row of every source ---

TEST_CASE("vendor_or_origin: a declared vendor stays, an empty one becomes via:<ecosystem>",
          "[sync][vendor]") {
    SwEntry declared;
    declared.publisher = "Acme";
    declared.ecosystem = "brew";
    vendor_or_origin(declared);
    CHECK(declared.publisher == "Acme");

    // The prefix is the wire form the server recognises (product_normalize.hpp kOriginLabelPrefix,
    // pinned to the same literal in test_product_normalize.cpp).
    CHECK(yuzu::agent::kOriginLabelPrefix == "via:");

    for (const char* eco : {"deb", "pacman", "apk", "rpm", "windows", "macos", "macos_pkgutil",
                            "brew", "snap", "flatpak", "optional_feature", "msi", "python",
                            "jvm"}) {
        INFO(eco);
        SwEntry e;
        e.ecosystem = eco;
        vendor_or_origin(e);
        CHECK(e.publisher == std::string("via:") + eco);
    }

    // An empty ecosystem is labelled `via:unknown`, never the bare `via:`.
    SwEntry no_eco;
    vendor_or_origin(no_eco);
    CHECK(no_eco.publisher == "via:unknown");

    // The pure record and hash functions take the publisher as given (so the server's golden vectors
    // for a publisher-less fixture hold); the PLANNER is the writer's single fallback site.
    SwEntry bare;
    bare.name = "n";
    bare.ecosystem = "brew";
    CHECK(fields_of(yuzu::agent::v3_record(bare))[2].empty());
    const auto plan = yuzu::agent::plan_section("pkg_inventory.packages", {bare}, std::nullopt, false);
    REQUIRE(plan.adds.size() == 1);
    CHECK(plan.adds[0].publisher == "via:brew");
}

TEST_CASE("a row whose publisher is an origin label hashes to the server's pinned digest",
          "[sync][hash][vendor]") {
    // The same row and digest as the server test "canonical_section_hash pins a row whose
    // publisher is an origin label (via:brew)" in test_software_inventory_store.cpp. Recipe:
    //   printf 'wget\0371.24\037via:brew\037\037pkg\037brew\037\037\037\037\037\037\037\037\037\037pkg_inventory.packages\036' | shasum -a 256
    SwEntry e;
    e.name = "wget";
    e.version = "1.24";
    e.publisher = "via:brew";
    e.kind = "pkg";
    e.ecosystem = "brew";
    e.source = "pkg_inventory.packages";
    CHECK(yuzu::agent::v3_section_hash({e}) ==
          "906ce129e4448180dcee1d554df55367a898b40e73551cf9dbfaa73d26d0c69f");
    // ...and the label is in the hash: the same row with the slot empty hashes differently.
    SwEntry bare = e;
    bare.publisher.clear();
    CHECK(yuzu::agent::v3_section_hash({bare}) != yuzu::agent::v3_section_hash({e}));
    // The planner labels the bare row to exactly the pinned form.
    CHECK(yuzu::agent::plan_section("pkg_inventory.packages", {bare}, std::nullopt, false)
              .section_hash == yuzu::agent::v3_section_hash({e}));
}

namespace {
namespace ia_inv = yuzu::installed_apps::inventory;

std::string inv_row_of(const std::optional<ia_inv::InvRecord>& r) {
    REQUIRE(r.has_value());
    return ia_inv::format_inv_row(*r);
}

// A row for the sources whose publisher the plugin takes from the OS rather than from a line this
// test can feed the parser (the Windows Uninstall hive, the macOS signing certificate, a receipt).
std::string inv_row(std::string name, std::string publisher, std::string kind, std::string eco) {
    ia_inv::InvRecord r;
    r.name = std::move(name);
    r.version = "1";
    r.publisher = std::move(publisher);
    r.kind = std::move(kind);
    r.ecosystem = std::move(eco);
    return ia_inv::format_inv_row(r);
}

// "<source>|<ecosystem>" -> the distinct publishers of that pair across one collector run.
std::map<std::string, std::set<std::string>> publishers_by_source_and_ecosystem(
    const std::string& blob) {
    std::map<std::string, std::set<std::string>> out;
    for (const auto& rec : plus_records(blob)) {
        const auto f = fields_of(rec);
        REQUIRE(f.size() == 16);
        out[f[15] + "|" + f[5]].insert(f[2]);
    }
    return out;
}
} // namespace

TEST_CASE("collector: every inventory action's rows carry exactly the publisher of their source",
          "[sync][vendor][collector]") {
    fake_mac();
    // installed_apps: one declared-vendor row and one vendorless row per ecosystem that has a
    // vendor, built through the plugin's own parsers (deb, rpm, pacman, apk) or its row builder.
    g_fake[0].out["list_inventory"] = nl({
        inv_row_of(ia_inv::parse_dpkg_inv_line(
            "bash\tii \t5.2.37-2\tarm64\tMatthias Klose <doko@debian.org>")),
        inv_row_of(ia_inv::parse_dpkg_inv_line("nomaint\tii \t1.0\tall\t")),
        // rpm: a Rocky Linux 9 row (PACKAGER is the build system, VENDOR the org) -> VENDOR; a row
        // with only PACKAGER -> PACKAGER; a row with neither -> no publisher (labelled by the core)
        inv_row_of(ia_inv::parse_rpm_inv_line(
            "libgcc\t(none)\t11.4.1\t2.1.el9\taarch64\tSun Nov 19 22:25:36 2023\t(none)\t89024a04\t"
            "Rocky Enterprise Software Foundation\t"
            "Rocky Linux Build System (Peridot) <releng@rockylinux.org>")),
        inv_row_of(ia_inv::parse_rpm_inv_line(
            "gpg-pubkey\t(none)\tabc123\t4f2a6fd2\t(none)\td\t(none)\t(none)\t(none)\tFedora (43) Signing")),
        inv_row_of(ia_inv::parse_rpm_inv_line("bare\t0\t1\t1\tnoarch\td\t(none)\t(none)\t(none)\t(none)")),
        inv_row_of(ia_inv::parse_pacman_inv_line("zlib 1:1.3.1-2")),
        inv_row_of(ia_inv::parse_apk_inv_line("musl-1.2.5-r0")),
        inv_row("Contoso Tool", "Contoso Ltd", "app", "windows"),
        inv_row("No Publisher Tool", "", "app", "windows"),
        inv_row("Acme App", "Developer ID Application: Acme Inc (ABCDE12345)", "app", "macos"),
        inv_row("Ad Hoc App", "", "app", "macos"),
        inv_row("com.example.pkg", "", "pkg", "macos_pkgutil"),
        inv_row("No Ecosystem", "", "package", ""),
    });
    // pkg_inventory: only Homebrew's presence row declares a vendor (the constant `Homebrew`); the
    // Chocolatey and winget presence rows, Chocolatey packages and the Appx roster carry none, so
    // the core labels them by origin.
    g_fake[1].out["managers"] = nl({
        supported_status("managers"),
        pkg::format_manager_row(pkg::Manager::homebrew, pkg::Presence::present, "4.1",
                                "/opt/homebrew", "-", ""),
        pkg::format_manager_row(pkg::Manager::chocolatey, pkg::Presence::present, "",
                                "C:\\ProgramData\\chocolatey", "lib_dirs=19", ""),
        pkg::format_manager_row(pkg::Manager::winget, pkg::Presence::present, "1.29.379.0",
                                "C:\\Program Files\\WindowsApps\\DesktopAppInstaller", "", "")});
    g_fake[1].out["packages"] =
        nl({supported_status("packages"),
            pkg::format_package_row("wget", "1.24", pkg::PackageKind::formula),
            "package|chocolatey|7zip|26.5.0|pkg"});
    g_fake[1].out["store_packages"] =
        nl({supported_status("store_packages"), snap_store_row("btop", "1.4.7", "app", "1073"),
            flatpak_store_row("org.gnome.Calculator", "app", kCalcCommit),
            appx_row("Microsoft.BingNews_4.1.24002.0_neutral_~_8wekyb3d8bbwe", "4.1.24002.0",
                     "neutral")});
    g_fake[2].out["list"] = capture_section("windows_optional_features", "windows.txt", "list");
    {
        msi::Inventory inv;
        inv.products.push_back({"{A}", "Contoso Msi", "1.0", "Contoso Ltd", {}});
        inv.products.push_back({"{B}", "Vendorless Msi", "1.0", "", {}});
        std::string out;
        for (const auto& row : msi::render(inv))
            out += row + '\n';
        g_fake[3].out["list_inventory"] = out;
    }
    // runtimes.python: the vendor column is read as a vendor on Windows and Linux (the Linux
    // producer always emits `-`) and ignored on macOS, where it is a bundle identifier; `-` is
    // no vendor on any OS.
    g_fake[4].out["python"] = nl({supported_status("python"),
                                  "python|cpython|3.14.6|C:/Python314/|PythonCore",
                                  "python|unmodelled|3.11|/usr/bin/python3.11|-"});
    // runtimes.dotnet: the publisher is the constant Microsoft whatever the vendor column says: the
    // `-` the Linux and native macOS legs emit and a foreign vendor both become Microsoft.
    // runtimes.jvm: the release file's IMPLEMENTOR, and a home with none (`-`) is labelled via:jvm.
    g_fake[4].out["dotnet"] = nl({supported_status("dotnet"),
                                  "dotnet|runtime|8.0.33|C:/Program Files/dotnet/|Microsoft",
                                  "dotnet|sdk|8.0.400|C:/Program Files/dotnet/sdk/8.0.400|Contoso",
                                  "dotnet|core|8.0.31|/usr/share/dotnet/shared/"
                                  "Microsoft.NETCore.App/8.0.31|-"});
    g_fake[4].out["jvm"] = nl({supported_status("jvm"),
                               "jvm|jdk|17.0.20|/opt/java/openjdk|Eclipse Adoptium",
                               "jvm|jre|-|/usr/lib/jvm/java-8-openjdk-amd64|-"});
    g_fake[5].out["ibm_mq"] = nl({st("ibm_mq", "supported", "-"), kMqRow});
    // hardware.drivers_inventory: the WMI provider (else the signer) is the publisher on Windows;
    // the fixed Linux provider `kernel` is not a vendor, so a module is labelled by origin.
    g_fake[6].out["drivers_inventory"] = nl({
        st("drivers_inventory", "supported", "-"),
        "driver_inv|AMD Audio|6.0.0.109|2025-03-26|AMD|SYSTEM|Some Signer|signed|oem18.inf|PCI/X",
        "driver_inv|Signer Only|1|2025-01-01|-|SYSTEM|Contoso Signer|signed|oem1.inf|PCI/Y",
        "driver_inv|No Vendor|-|-|-|-|-|-|-|ACP/Z"});
    auto plugins = with_middleware();
    plugins["hardware"] = &kFakeHw;

    const auto got = collect_with(plugins);
    REQUIRE(got.has_value());
    const auto by = publishers_by_source_and_ecosystem(got->first);

    using Set = std::set<std::string>;
    const std::map<std::string, Set> expected = {
        {"installed_apps.list_inventory|deb", {"Matthias Klose <doko@debian.org>", "via:deb"}},
        {"installed_apps.list_inventory|rpm",
         {"Rocky Enterprise Software Foundation", "Fedora (43) Signing", "via:rpm"}},
        {"installed_apps.list_inventory|pacman", {"via:pacman"}},
        {"installed_apps.list_inventory|apk", {"via:apk"}},
        {"installed_apps.list_inventory|windows", {"Contoso Ltd", "via:windows"}},
        {"installed_apps.list_inventory|macos",
         {"Developer ID Application: Acme Inc (ABCDE12345)", "via:macos"}},
        {"installed_apps.list_inventory|macos_pkgutil", {"via:macos_pkgutil"}},
        {"installed_apps.list_inventory|", {"via:unknown"}},
        {"pkg_inventory.managers|brew", {"Homebrew"}},
        {"pkg_inventory.managers|chocolatey", {"via:chocolatey"}},
        {"pkg_inventory.managers|winget", {"via:winget"}},
        {"pkg_inventory.packages|brew", {"via:brew"}},
        {"pkg_inventory.packages|chocolatey", {"via:chocolatey"}},
        {"pkg_inventory.store_packages|snap", {"via:snap"}},
        {"pkg_inventory.store_packages|flatpak", {"via:flatpak"}},
        {"pkg_inventory.store_packages|appx", {"via:appx"}},
        {"windows_optional_features.list|optional_feature", {"Microsoft"}},
        {"msi_packages.list_inventory|msi", {"Contoso Ltd", "via:msi"}},
        {"runtimes.python|python",
         yuzu::agent::kPythonVendorColumnIsVendor ? Set{"PythonCore", "via:python"}
                                                  : Set{"via:python"}},
        {"middleware.ibm_mq|ibm_mq", {"IBM"}},
        {"runtimes.dotnet|dotnet", {"Microsoft"}},
        {"runtimes.jvm|jvm", {"Eclipse Adoptium", "via:jvm"}},
#if defined(_WIN32)
        {"hardware.drivers_inventory|windows", {"AMD", "Contoso Signer", "via:windows"}},
#else
        {"hardware.drivers_inventory|kernel_module", {"via:kernel_module"}},
#endif
    };
    CHECK(by == expected);

    // Every action of the table is exercised: a new inventory action without a case here fails.
    for (const auto& [plugin, action, limit] : yuzu::agent::installed_software_actions()) {
        static_cast<void>(limit);
        const std::string source = std::string(plugin) + "." + std::string(action);
        INFO(source);
        const bool seen = std::any_of(by.begin(), by.end(), [&](const auto& kv) {
            return kv.first.starts_with(source + "|");
        });
        CHECK(seen);
    }
}

// ============================================================================
// hardware.drivers_inventory (SAM-15: drivers are a daily-sync section)
// ============================================================================

TEST_CASE("hardware drivers adapter: the Windows sample maps to kind driver / ecosystem windows",
          "[sync][parse][adapter][drivers]") {
    const auto r = parse_hardware_drivers_inventory_output(
        capture_section("hardware", "windows.txt", "drivers_inventory"),
        /*kernel_module_leg=*/false);
    REQUIRE(r.status == Status::ok);
    REQUIRE_FALSE(r.entries.empty());
    for (const auto& e : r.entries) {
        CHECK(e.kind == "driver");
        CHECK(e.ecosystem == "windows");
        CHECK_FALSE(e.name.empty());
        CHECK(e.source.empty()); // the collector stamps source
        CHECK((e.signature_status == "signed" || e.signature_status == "unsigned" ||
               e.signature_status.empty()));
    }
    const auto by_name = [&](std::string_view n) -> const SwEntry& {
        const auto it = std::find_if(r.entries.begin(), r.entries.end(),
                                     [&](const SwEntry& e) { return e.name == n; });
        REQUIRE(it != r.entries.end());
        return *it;
    };
    // A bound driver: version, date, provider and signature from the row; class/INF/hwid dropped.
    const auto& amd = by_name("AMD Audio CoProcessor");
    CHECK(amd.version == "6.0.0.109");
    CHECK(amd.install_date == "2025-03-26");
    CHECK(amd.publisher == "AMD");
    CHECK(amd.signature_status == "signed");
    // A device with no driver bound: every absent value (`-`) is empty, not a literal dash.
    const auto& bare = by_name("ACP HDA Node");
    CHECK(bare.version.empty());
    CHECK(bare.install_date.empty());
    CHECK(bare.publisher.empty()); // the writer labels it via:windows
    CHECK(bare.signature_status.empty());
}

TEST_CASE("hardware drivers adapter: publisher is the provider, else the signer; unsigned is carried",
          "[sync][parse][adapter][drivers]") {
    const auto r = parse_hardware_drivers_inventory_output(
        nl({st("drivers_inventory", "supported", "-"),
            "driver_inv|A|1|2025-01-01|Prov|SYSTEM|Sig|signed|a.inf|PCI/A",
            "driver_inv|B|-|-|-|-|Only Signer|unsigned|-|-",
            "driver_inv|C|-|-|-|-|-|bogus|-|-",
            "driver_inv|-|1|-|P|-|-|-|-|-",          // no name: seen, not mapped
            "driver_inv|too|few|tokens",             // wrong width: dropped
            "driver_inv|D|1|-|P|-|-|-|-|-|extra"}),  // over-wide: dropped, never truncated
        /*kernel_module_leg=*/false);
    REQUIRE(r.status == Status::ok);
    REQUIRE(r.entries.size() == 3);
    CHECK(r.entries[0].publisher == "Prov");
    CHECK(r.entries[1].publisher == "Only Signer");
    CHECK(r.entries[1].signature_status == "unsigned");
    CHECK(r.entries[2].publisher.empty());
    CHECK(r.entries[2].signature_status.empty()); // anything but signed|unsigned proves nothing
    // An escaped pipe in a free-text field is one field, unescaped.
    const auto p = parse_hardware_drivers_inventory_output(
        nl({st("drivers_inventory", "supported", "-"),
            "driver_inv|Foo \\| Bar|1|-|Acme \\| Co|-|-|-|-|-"}),
        false);
    REQUIRE(p.entries.size() == 1);
    CHECK(p.entries[0].name == "Foo | Bar");
    CHECK(p.entries[0].publisher == "Acme | Co");
}

TEST_CASE("hardware drivers adapter: the Linux sample maps to kernel_module and blanks the fixed provider",
          "[sync][parse][adapter][drivers]") {
    const auto r = parse_hardware_drivers_inventory_output(
        capture_section("hardware", "linux.txt", "drivers_inventory"),
        /*kernel_module_leg=*/true);
    REQUIRE(r.status == Status::ok);
    REQUIRE_FALSE(r.entries.empty());
    for (const auto& e : r.entries) {
        CHECK(e.kind == "driver");
        CHECK(e.ecosystem == "kernel_module");
        // `kernel` is the producer's fixed label for the source, not a vendor: not carried, so the
        // writer's origin label (via:kernel_module) is the publisher.
        CHECK(e.publisher.empty());
        CHECK(e.install_date.empty());
    }
    const auto it = std::find_if(r.entries.begin(), r.entries.end(),
                                 [](const SwEntry& e) { return e.name == "bridge"; });
    REQUIRE(it != r.entries.end());
    CHECK(it->version == "2.3");
    const auto bare = std::find_if(r.entries.begin(), r.entries.end(),
                                   [](const SwEntry& e) { return e.name == "autofs4"; });
    REQUIRE(bare != r.entries.end());
    CHECK(bare->version.empty());
}

TEST_CASE("hardware drivers adapter: the status row decides; macOS is unsupported with no rows",
          "[sync][parse][adapter][drivers]") {
    const auto mac = parse_hardware_drivers_inventory_output(
        capture_section("hardware", "macos.txt", "drivers_inventory"), true);
    CHECK(mac.status == Status::unsupported);
    CHECK(mac.entries.empty());
    const std::string row = "driver_inv|A|1|-|P|-|-|-|-|-";
    const auto constrained = parse_hardware_drivers_inventory_output(
        nl({st("drivers_inventory", "constrained", "linux:drivers_inventory:row_cap"), row}), true);
    CHECK(constrained.status == Status::constrained);
    CHECK(constrained.entries.empty());
    CHECK(constrained.reason == "linux:drivers_inventory:row_cap");
    CHECK(parse_hardware_drivers_inventory_output(nl({row}), true).status == Status::failed);
    CHECK(parse_hardware_drivers_inventory_output("", true).status == Status::failed);
    CHECK(parse_hardware_drivers_inventory_output(nl({st("drivers_inventory", "supported", "-")}), true)
              .status == Status::ok);
}

TEST_CASE("collector: drivers are their own section, kind driver, no per-user path",
          "[sync][collector][drivers]") {
    fake_mac();
    g_fake[6].out["drivers_inventory"] = nl({
        st("drivers_inventory", "supported", "-"),
        "driver_inv|bridge|2.3|-|kernel|module|-|-|-|-",
        "driver_inv|autofs4|-|-|kernel|module|-|-|-|-"});
    auto plugins = all_plugins();
    plugins["hardware"] = &kFakeHw;
    const auto got = collect_with(plugins);
    REQUIRE(got.has_value());
    const auto secs = sections_of(got->first);
    const V3Sec* d = find_sec(secs, "hardware.drivers_inventory");
    REQUIRE(d != nullptr);
    CHECK(d->status == "full");
    REQUIRE(d->adds.size() == 2);
    for (const auto& body : d->adds) {
        const auto f = fields_of(body);
        CHECK(f[4] == "driver");
        CHECK(f[15] == "hardware.drivers_inventory");
        CHECK_FALSE(f[2].empty()); // publisher: via:<ecosystem>
        CHECK(f[12].empty());      // install_location
    }
    // The mac host has no drivers inventory: not_collected, no rows (the plugin answers unsupported).
    g_fake[6].out["drivers_inventory"] =
        yuzu::shared::format_status_row("drivers_inventory", yuzu::shared::StatusLevel::unsupported,
                                        "macos:no_enumeration_api") +
        "\n";
    const auto mac = section_of(plugins, "hardware.drivers_inventory");
    REQUIRE(mac.has_value());
    CHECK(mac->status == "not_collected");
    CHECK(mac->adds.empty());
}

// ============================================================================
// SAM-15: the v3 sectioned collector, driven the way the scheduler drives it
// ============================================================================

namespace {

constexpr const char* kFacetApps = "installed_apps.list_inventory";
constexpr const char* kFacetPkgs = "pkg_inventory.packages";
constexpr const char* kFacetPy = "runtimes.python";

// A macOS-shaped host: the committed samples for the supported facets, and store_packages, msi, WOF
// and the drivers inventory answering `unsupported`, so four facets are permanently status-only (as
// on every real host, which always has facets its OS cannot collect).
void fake_mac_host() {
    fake_mac();
    g_fake[5].out["ibm_mq"] = supported_status("ibm_mq") + "\n";
    g_fake[6].out["drivers_inventory"] =
        yuzu::shared::format_status_row("drivers_inventory", yuzu::shared::StatusLevel::unsupported,
                                        "macos:no_enumeration_api") +
        "\n";
}

// Every facet answers a clean read, so each is a FULL section: installed_apps carries three rows,
// the rest are honest-empty.
void fake_all_supported() {
    reset_fakes();
    g_fake[0].out["list_inventory"] = "inv|alpha|1.0|Acme\ninv|beta|2.0|Acme\ninv|gamma|3.0|Acme\n";
    g_fake[1].out["managers"] = supported_status("managers") + "\n";
    g_fake[1].out["packages"] = supported_status("packages") + "\n";
    g_fake[1].out["store_packages"] = supported_status("store_packages") + "\n";
    g_fake[2].out["list"] = "feature|Feat|enabled|0\n";
    g_fake[3].out["list_inventory"] = "status|list_inventory|supported|-\n";
    g_fake[5].out["ibm_mq"] = supported_status("ibm_mq") + "\n";
    g_fake[6].out["drivers_inventory"] = supported_status("drivers_inventory") + "\n";
}

SyncPluginMap every_plugin() {
    SyncPluginMap m = with_middleware();
    m["hardware"] = &kFakeHw;
    return m;
}

std::string acked_key(std::string_view facet) {
    return "sync.installed_software." + std::string(facet) + ".acked";
}

std::size_t full_sections(const std::string& blob) {
    std::size_t n = 0;
    for (const auto& sec : sections_of(blob))
        n += sec.status == "full";
    return n;
}

} // namespace

TEST_CASE("collector: an unchanged pass writes no section, keeps the report hash and asks for no blob",
          "[sync][collector][v3]") {
    // A real-shaped host: four facets are permanently status-only, and they are sent once.
    fake_mac_host();
    Collector c(every_plugin());
    const auto first = c.collect_forced();
    REQUIRE(first.has_value());
    const auto sent = sections_of(first->first);
    CHECK(sent.size() == 12); // one section per facet, and the component facet's hold (`awaiting_settings`)
    CHECK(find_sec(sent, "msi_packages.list_inventory")->status == "not_collected");
    CHECK(find_sec(sent, "hardware.drivers_inventory")->status == "not_collected");
    CHECK(c.src.wants_blob());
    c.ack();
    c.settle_components(); // this harness has no component plugin: its `not_loaded` is sent once

    c.pass_cooldown(); // past the cooldown: the plugins are dispatched again
    const auto second = c.collect();
    REQUIRE(second.has_value());
    CHECK(second->second == first->second);        // identical report hash
    CHECK(sections_of(second->first).empty());      // nothing changed: no section at all
    CHECK_FALSE(c.src.wants_blob());                // so the scheduler sends the hash alone
    CHECK_FALSE(c.src.has_more());
}

TEST_CASE("collector: a section header carries the measured bytes_read and a non-negative duration",
          "[sync][collector][v3]") {
    fake_all_supported();
    // The oracle for what the collector captured: the same in-process fake, dispatched directly.
    const std::string captured =
        yuzu::agent::LocalDispatcher{}.run(&kFakeIa, "list_inventory").captured;
    REQUIRE_FALSE(captured.empty());
    Collector c(all_plugins()); // no middleware or hardware plugin: those two facets never run
    const auto got = c.collect();
    REQUIRE(got.has_value());
    const auto secs = sections_of(got->first);
    const V3Sec* apps = find_sec(secs, kFacetApps);
    REQUIRE(apps != nullptr);
    CHECK(apps->bytes_read == std::to_string(captured.size()));
    // duration_ms is real-clock telemetry (excluded from every hash), so only its shape is pinned.
    CHECK(std::stoll(apps->duration_ms) >= 0);
    const V3Sec* never_ran = find_sec(secs, "hardware.drivers_inventory");
    REQUIRE(never_ran != nullptr);
    CHECK(never_ran->status == "not_collected");
    CHECK(never_ran->bytes_read == "0");
}

TEST_CASE("collector: a status-only section is re-sent only on a change, a nack, a forced send, a lost "
          "response or after its facet returned rows",
          "[sync][collector][v3]") {
    fake_mac_host();
    Collector c(every_plugin());
    constexpr const char* kMsi = "msi_packages.list_inventory";
    const auto statuses_only = [](const std::string& blob) {
        std::vector<std::string> out;
        for (const auto& sec : sections_of(blob)) {
            if (sec.status != "full" && sec.status != "delta")
                out.push_back(sec.facet);
        }
        return out;
    };
    REQUIRE(c.collect_forced().has_value());
    c.ack();
    c.settle_components();

    SECTION("same status and token: quiet") {
        c.pass_cooldown();
        CHECK(statuses_only(c.collect()->first).empty());
    }
    SECTION("a changed status is a change: the section is sent again, then quiet") {
        c.pass_cooldown();
        g_fake[3].rc["list_inventory"] = 1; // not_collected -> constrained `rc=1`
        const auto changed = c.collect();
        REQUIRE(changed.has_value());
        CHECK(statuses_only(changed->first) == std::vector<std::string>{kMsi});
        CHECK(c.src.wants_blob());
        c.ack();
        c.pass_cooldown();
        CHECK(statuses_only(c.collect()->first).empty());
        // ...and a changed token on the same status is a change too.
        c.pass_cooldown();
        g_fake[3].rc["list_inventory"] = 2; // constrained `rc=2`
        CHECK(statuses_only(c.collect()->first) == std::vector<std::string>{kMsi});
    }
    SECTION("a section that was never acknowledged is sent again") {
        c.pass_cooldown();
        g_fake[3].rc["list_inventory"] = 1;
        REQUIRE(c.collect().has_value()); // not acknowledged (the send failed)
        const auto retry = c.collect();   // inside the cooldown: the cached answer
        CHECK(statuses_only(retry->first) == std::vector<std::string>{kMsi});
    }
    SECTION("a send whose response was lost: the status that reverts is sent again") {
        c.pass_cooldown();
        g_fake[3].rc["list_inventory"] = 1; // not_collected -> constrained `rc=1`
        const auto lost = c.collect();
        REQUIRE(lost.has_value());
        CHECK(statuses_only(lost->first) == std::vector<std::string>{kMsi});
        // The server applied it but the response never arrived, so there is no on_ack: what the
        // server holds is unknown, and the acknowledged `not_collected` proves nothing about it.
        c.pass_cooldown();
        g_fake[3].rc.erase("list_inventory"); // back to the acknowledged `not_collected`
        const auto back = c.collect();
        REQUIRE(back.has_value());
        CHECK(statuses_only(back->first) == std::vector<std::string>{kMsi});
        CHECK(c.src.wants_blob());
    }
    SECTION("a lost FULL response: the acknowledged degraded status that follows is sent again") {
        c.pass_cooldown();
        g_fake[3].rc["list_inventory"] = 1; // constrained `rc=1`, acknowledged
        REQUIRE(statuses_only(c.collect()->first) == std::vector<std::string>{kMsi});
        c.ack();
        c.pass_cooldown();
        g_fake[3].rc.erase("list_inventory");
        g_fake[3].out["list_inventory"] = "status|list_inventory|supported|-\n"; // rows: FULL
        const auto full = c.collect();
        REQUIRE(full.has_value());
        REQUIRE(find_sec(sections_of(full->first), kMsi)->status == "full");
        // The server applied the FULL but the response never arrived (no on_ack): it now shows
        // rows as current. The facet degrades back to the status it last had acknowledged while a
        // sibling changes, so the report is not hash-only and nothing in-band would notice an
        // omitted section. The degraded status must be sent, not read as unchanged.
        c.pass_cooldown();
        g_fake[3].rc["list_inventory"] = 1;
        g_fake[0].out["list_inventory"] = "inv|alpha|1.0|Acme\n";
        const auto back = c.collect();
        REQUIRE(back.has_value());
        const auto secs = sections_of(back->first);
        REQUIRE(find_sec(secs, kFacetApps) != nullptr); // the sibling's change went out
        CHECK(statuses_only(back->first) == std::vector<std::string>{kMsi});
        REQUIRE(find_sec(secs, kMsi) != nullptr);
        CHECK(find_sec(secs, kMsi)->status == "constrained");
    }
    SECTION("a nack of that facet sends it again") {
        c.pass_cooldown();
        REQUIRE(c.collect().has_value());
        c.ack({std::string("installed_software:") + kMsi});
        const auto again = c.collect();
        REQUIRE(again.has_value());
        CHECK(statuses_only(again->first) == std::vector<std::string>{kMsi});
    }
    SECTION("a forced send carries every status-only section: never a header-only blob") {
        c.pass_cooldown();
        const auto forced = c.collect_forced();
        REQUIRE(forced.has_value());
        CHECK(statuses_only(forced->first) ==
              std::vector<std::string>{"pkg_inventory.store_packages",
                                       "windows_optional_features.list", kMsi,
                                       "hardware.drivers_inventory", "components"});
        CHECK(full_sections(forced->first) == 7);
    }
    SECTION("the facet returning rows is full, and a later status change is sent") {
        c.pass_cooldown();
        g_fake[3].out["list_inventory"] = "status|list_inventory|supported|-\n";
        const auto rows = c.collect();
        REQUIRE(rows.has_value());
        CHECK(find_sec(sections_of(rows->first), kMsi)->status == "full");
        c.ack();
        c.pass_cooldown();
        g_fake[3].out["list_inventory"] =
            msi::unsupported_status_row("macos:owned_by_installed_apps") + "\n";
        const auto back = c.collect();
        REQUIRE(back.has_value());
        CHECK(statuses_only(back->first) == std::vector<std::string>{kMsi});
    }
}

TEST_CASE("collector: one upgraded row is exactly one delta section with one - and one + and expect",
          "[sync][collector][v3]") {
    fake_all_supported();
    Collector c(every_plugin());
    const auto first = c.collect_forced();
    REQUIRE(first.has_value());
    const auto before = sections_of(first->first);
    const auto base_hash = yuzu::agent::v3_section_hash(entries_of(*find_sec(before, kFacetApps)));
    c.ack();
    c.settle_components();

    c.pass_cooldown();
    g_fake[0].out["list_inventory"] = "inv|alpha|1.0|Acme\ninv|beta|2.1|Acme\ninv|gamma|3.0|Acme\n";
    const auto second = c.collect();
    REQUIRE(second.has_value());
    const auto secs = sections_of(second->first);
    REQUIRE(secs.size() == 1); // every other section is omitted
    const V3Sec& d = secs[0];
    CHECK(d.facet == kFacetApps);
    CHECK(d.status == "delta");
    CHECK(d.base == base_hash);
    CHECK(d.dels.size() == 1);
    REQUIRE(d.adds.size() == 1);
    CHECK(fields_of(d.adds[0])[0] == "beta");
    CHECK(fields_of(d.adds[0])[1] == "2.1");
    // expect = the section hash after the delta: the full set under the new rows
    std::vector<SwEntry> now;
    for (const auto* v : {"1.0", "2.1", "3.0"}) {
        SwEntry e;
        e.name = std::string(v) == "1.0" ? "alpha" : std::string(v) == "2.1" ? "beta" : "gamma";
        e.version = v;
        e.publisher = "Acme";
        e.source = kFacetApps;
        now.push_back(e);
    }
    CHECK(d.expect == yuzu::agent::v3_section_hash(now));
    CHECK(c.src.wants_blob());
    // the removed row's hash is the OLD beta's (the server's instance_key)
    SwEntry old_beta;
    old_beta.name = "beta";
    old_beta.version = "2.0";
    old_beta.publisher = "Acme";
    old_beta.source = kFacetApps;
    CHECK(d.dels[0] == yuzu::agent::v3_row_hash(old_beta));
}

TEST_CASE("collector: a degraded plugin is status-only, the others still full or delta, and a changed "
          "token reaches the server even though the held hash did not move",
          "[sync][collector][v3]") {
    fake_all_supported();
    Collector c(every_plugin());
    g_fake[4].out["python"] = nl({supported_status("python")});
    g_fake[4].result_status["python"] = {YUZU_RESULT_STATUS_CONSTRAINED,
                                         YUZU_RESULT_COMPLETENESS_PARTIAL, "linux:runtimes:a"};
    const auto first = c.collect_forced();
    REQUIRE(first.has_value());
    const auto s1 = sections_of(first->first);
    CHECK(find_sec(s1, kFacetPy)->status == "constrained");
    CHECK(find_sec(s1, kFacetPy)->token == "linux:runtimes:a");
    CHECK(find_sec(s1, kFacetApps)->status == "full");
    CHECK(full_sections(first->first) == 10);
    c.ack();
    c.settle_components();

    // Same degradation, a different token: the held set (and so the report hash) is unchanged, but
    // a section was emitted, so the blob is sent and the server learns the new reason.
    c.pass_cooldown();
    g_fake[4].result_status["python"] = {YUZU_RESULT_STATUS_CONSTRAINED,
                                         YUZU_RESULT_COMPLETENESS_PARTIAL, "linux:runtimes:b"};
    const auto second = c.collect();
    REQUIRE(second.has_value());
    CHECK(second->second == first->second);
    const auto s2 = sections_of(second->first);
    REQUIRE(s2.size() == 1);
    CHECK(s2[0].facet == kFacetPy);
    CHECK(s2[0].token == "linux:runtimes:b");
    CHECK(c.src.wants_blob());
    c.ack();

    // Recovery: the facet's acked set was erased by the status-only ack, so the next row-bearing
    // section is FULL (the server refuses a delta over a facet whose status is not full or delta).
    c.pass_cooldown();
    g_fake[4].result_status.erase("python");
    g_fake[4].out["python"] = nl({supported_status("python"), "python|cpython|3.13.1|/p|PythonCore"});
    const auto third = c.collect();
    REQUIRE(third.has_value());
    const auto s3 = sections_of(third->first);
    REQUIRE(s3.size() == 1);
    CHECK(s3[0].status == "full");
    CHECK(s3[0].base.empty());
}

TEST_CASE("collector: acknowledgement commits sections; nacks mark a facet or the whole source full",
          "[sync][collector][v3]") {
    fake_all_supported();
    Collector c(every_plugin());
    const auto first = c.collect_forced();
    REQUIRE(first.has_value());
    // The acked value is written only by a clean acknowledgement, never by collect().
    CHECK(c.kv.count(acked_key(kFacetApps)) == 0);
    c.ack();
    REQUIRE(c.kv.count(acked_key(kFacetApps)) == 1);
    const auto decoded = yuzu::agent::acked_decode(c.kv[acked_key(kFacetApps)]);
    REQUIRE(decoded.has_value());
    CHECK(decoded->row_hashes.size() == 3);

    // A per-facet nack: that facet is full again, nothing else is resent.
    c.pass_cooldown();
    g_fake[0].out["list_inventory"] = "inv|alpha|1.0|Acme\ninv|beta|2.1|Acme\ninv|gamma|3.0|Acme\n";
    const auto delta = c.collect();
    REQUIRE(delta.has_value());
    CHECK(find_sec(sections_of(delta->first), kFacetApps)->status == "delta");
    c.ack({std::string("installed_software:") + kFacetApps});
    // the nacked delta was NOT committed: the persisted set is still the first pass's
    CHECK(yuzu::agent::acked_decode(c.kv[acked_key(kFacetApps)])->section_hash ==
          decoded->section_hash);
    CHECK(c.kv["sync.installed_software.installed_apps.list_inventory.need_full"] == "1");
    c.pass_cooldown();
    const auto resend = c.collect();
    REQUIRE(resend.has_value());
    const auto rs = sections_of(resend->first);
    REQUIRE(rs.size() == 1);
    CHECK(rs[0].facet == kFacetApps);
    CHECK(rs[0].status == "full");
    c.ack();
    CHECK(c.kv["sync.installed_software.installed_apps.list_inventory.need_full"] == "0");

    // A whole-source nack: every facet is full next, and nothing from the nacked pass is committed.
    c.pass_cooldown();
    c.ack({"installed_software"});
    c.pass_cooldown();
    const auto all_again = c.collect();
    REQUIRE(all_again.has_value());
    CHECK(full_sections(all_again->first) == 11);
}

TEST_CASE("collector: a token that is only the source prefix, or a lookalike without the colon, "
          "nacks nothing and the acknowledgement commits",
          "[sync][collector][v3]") {
    fake_all_supported();
    Collector c(every_plugin());
    REQUIRE(c.collect_forced().has_value());
    // The scheduler never passes any of these (it matches the name or `name:`), but the hook is
    // public: a bare `installed_software:` names no facet, a lookalike whose 19th byte is not `:`
    // must not be read as `installed_software:<facet>` from byte 20 on, and neither may a foreign
    // token that merely has its `:` in the 19th place.
    c.ack({"installed_software:",
           std::string("installed_softwareX") + kFacetApps,
           std::string("XXXXXXXXXXXXXXXXXX:") + kFacetApps});
    REQUIRE(c.kv.count(acked_key(kFacetApps)) == 1);
    for (const auto& [key, value] : c.kv) {
        CAPTURE(key);
        if (key.ends_with(".need_full"))
            CHECK(value != "1");
    }
}

TEST_CASE("collector: a status-only acknowledgement erases the acked set", "[sync][collector][v3]") {
    fake_all_supported();
    Collector c(every_plugin());
    REQUIRE(c.collect_forced().has_value());
    c.ack();
    REQUIRE_FALSE(c.kv[acked_key(kFacetPkgs)].empty());

    c.pass_cooldown();
    g_fake[1].rc["packages"] = 1;
    const auto bad = c.collect();
    REQUIRE(bad.has_value());
    CHECK(find_sec(sections_of(bad->first), kFacetPkgs)->status == "constrained");
    CHECK(c.src.wants_blob());
    c.ack();
    CHECK(c.kv[acked_key(kFacetPkgs)].empty()); // erased

    c.pass_cooldown();
    g_fake[1].rc.clear();
    const auto good = c.collect();
    REQUIRE(good.has_value());
    const auto secs = sections_of(good->first);
    REQUIRE(secs.size() == 1);
    CHECK(secs[0].status == "full"); // never a delta after a status-only section
}

TEST_CASE("collector: the acked state survives a restart, and a garbled value is read as no acked set",
          "[sync][collector][v3]") {
    fake_all_supported();
    std::map<std::string, std::string> persisted;
    {
        // With a component plugin: its row-bearing section is acknowledged and persisted, so a
        // restarted source has nothing of that facet to resend (a status-only one is not persisted).
        Collector c(with_component(every_plugin()));
        REQUIRE(c.collect_forced().has_value());
        c.ack();
        c.settle_components();
        persisted = c.kv;
    }
    SECTION("a valid value round-trips: the restarted source sends nothing for an unchanged facet") {
        Collector c(with_component(every_plugin()));
        c.kv = persisted;
        const auto got = c.collect();
        REQUIRE(got.has_value());
        CHECK(sections_of(got->first).empty());
    }
    SECTION("a garbled acked value (bad head / torn body) is read as no acked set: that facet is full") {
        for (const auto& bad : {std::string("not-a-hash\nabc"),
                                persisted[acked_key(kFacetApps)].substr(
                                    0, persisted[acked_key(kFacetApps)].size() - 5)}) {
            Collector c(with_component(every_plugin()));
            c.kv = persisted;
            c.kv[acked_key(kFacetApps)] = bad;
            const auto got = c.collect();
            REQUIRE(got.has_value());
            const auto secs = sections_of(got->first);
            REQUIRE(secs.size() == 1);
            CHECK(secs[0].facet == kFacetApps);
            CHECK(secs[0].status == "full");
        }
    }
    SECTION("an acknowledged status-only section is not persisted: the restarted source sends it again") {
        fake_mac_host();
        constexpr const char* kMsi = "msi_packages.list_inventory";
        std::map<std::string, std::string> saved;
        std::string status, token;
        {
            Collector first(every_plugin());
            const auto sent = first.collect_forced();
            REQUIRE(sent.has_value());
            const auto secs = sections_of(sent->first);
            const V3Sec* msi = find_sec(secs, kMsi);
            REQUIRE(msi != nullptr);
            status = msi->status;
            token = msi->token;
            first.ack();
            saved = first.kv;
        }
        CHECK(status == "not_collected");
        Collector rebuilt(every_plugin());
        rebuilt.kv = saved;
        const auto again = rebuilt.collect();
        REQUIRE(again.has_value());
        const auto secs = sections_of(again->first);
        const V3Sec* msi = find_sec(secs, kMsi);
        REQUIRE(msi != nullptr);
        CHECK(msi->status == status);
        CHECK(msi->token == token);
    }
    SECTION("a persisted need_full flag survives a restart") {
        Collector c(with_component(every_plugin()));
        c.kv = persisted;
        c.kv["sync.installed_software.runtimes.python.need_full"] = "1";
        const auto got = c.collect();
        REQUIRE(got.has_value());
        const auto secs = sections_of(got->first);
        REQUIRE(secs.size() == 1);
        CHECK(secs[0].facet == kFacetPy);
        CHECK(secs[0].status == "full");
    }
}

TEST_CASE("collector: a first contact over the per-call row cap is split across collections",
          "[sync][collector][v3][cap]") {
    reset_fakes();
    // 24,000 rows over two facets: 12,000 `+` per facet, 20,000 per call.
    g_fake[0].out["list_inventory"] = inv_lines(12000);
    std::string formulae = supported_status("packages") + "\n";
    for (int i = 0; i < 12000; ++i)
        formulae += pkg::format_package_row("f" + std::to_string(i), "1.0",
                                            pkg::PackageKind::formula) + "\n";
    g_fake[1].out["packages"] = formulae;
    g_fake[1].out["managers"] = supported_status("managers") + "\n";
    g_fake[1].out["store_packages"] = supported_status("store_packages") + "\n";
    SyncPluginMap plugins = {{"installed_apps", &kFakeIa}, {"pkg_inventory", &kFakePkg}};
    Collector c(plugins);

    const auto first = c.collect_forced();
    REQUIRE(first.has_value());
    const auto s1 = sections_of(first->first);
    CHECK(find_sec(s1, kFacetApps)->status == "full");
    CHECK(find_sec(s1, kFacetPkgs) == nullptr); // deferred, not written
    CHECK(c.src.has_more());
    // Not held until sent: the claimed hash covers the facets actually written (apps plus the two
    // small pkg_inventory facets), so the server converges to it after this call.
    std::vector<std::pair<std::string, std::string>> held;
    for (const auto& sec : s1) {
        if (sec.status == "full")
            held.emplace_back(sec.facet, yuzu::agent::v3_section_hash(entries_of(sec)));
    }
    CHECK(first->second == yuzu::agent::v3_report_hash(held));
    c.ack();

    // The next collection sits inside the cooldown: no plugin is dispatched again, so the rest is
    // built from the rows already collected. Prove it: the plugin's answer changes in between,
    // and the dispatch counter must not move.
    int dispatched_before = 0;
    for (const auto& f : g_fake)
        dispatched_before += f.calls.load();
    REQUIRE(dispatched_before > 0);
    std::string changed = supported_status("packages") + "\n";
    for (int i = 0; i < 12000; ++i)
        changed += pkg::format_package_row("g" + std::to_string(i), "9.9", pkg::PackageKind::formula) + "\n";
    g_fake[1].out["packages"] = changed;
    const auto second = c.collect();
    REQUIRE(second.has_value());
    int dispatched_after = 0;
    for (const auto& f : g_fake)
        dispatched_after += f.calls.load();
    CHECK(dispatched_after == dispatched_before);
    const auto s2 = sections_of(second->first);
    // The only section is the deferred one: the absent plugins' status-only sections were
    // acknowledged with the first collection and are not sent again.
    REQUIRE(s2.size() == 1);
    CHECK(s2[0].facet == kFacetPkgs);
    CHECK(s2[0].status == "full");
    REQUIRE(s2[0].adds.size() == 12000);
    // ...and they are the CACHED rows ("f<n>" at 1.0), not the plugin's new answer ("g<n>").
    CHECK(entries_of(s2[0]).front().version == "1.0");
    CHECK_FALSE(c.src.has_more());
}

namespace {
// A plugin whose every action blocks until the test releases it, counting how many times it was
// entered: the detached-worker half of the collector, driven with a real thread and no sleep.
std::atomic<int> g_blocking_entered{0};
std::promise<void> g_blocking_release_p;
std::shared_future<void> g_blocking_release;

int blocking_execute(YuzuCommandContext* ctx, const char* /*action*/, const YuzuParam* /*params*/,
                     std::size_t /*param_count*/) {
    ++g_blocking_entered;
    g_blocking_release.wait();
    yuzu_ctx_write_output(ctx, "inv|alpha|1.0|Acme\n");
    yuzu_ctx_set_result_status(ctx, YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL, "");
    return 0;
}
const char* const kBlockingActions[] = {"list_inventory", nullptr};
const YuzuPluginDescriptor kBlockingIa = {YUZU_PLUGIN_ABI_VERSION, "installed_apps", "1.0.0",
                                          "test fake", kBlockingActions, nullptr, nullptr,
                                          blocking_execute, nullptr};

// A three-action plugin (pkg_inventory's shape) of which only `managers` hangs: the siblings
// would answer at once if they were ever entered.
int hung_managers_execute(YuzuCommandContext* ctx, const char* action, const YuzuParam* /*params*/,
                          std::size_t /*param_count*/) {
    ++g_blocking_entered;
    if (std::string_view(action) == "managers")
        g_blocking_release.wait();
    const std::string row =
        yuzu::shared::format_status_row(action, yuzu::shared::StatusLevel::supported, "") + "\n";
    yuzu_ctx_write_output(ctx, row.c_str());
    yuzu_ctx_set_result_status(ctx, YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL, "");
    return 0;
}
const YuzuPluginDescriptor kHungManagersPkg = {YUZU_PLUGIN_ABI_VERSION, "pkg_inventory", "1.0.0",
                                               "test fake", kFakePkgActions, nullptr, nullptr,
                                               hung_managers_execute, nullptr};
} // namespace

TEST_CASE("collector: a blocked plugin times out alone, stays single-flight, and clears when it returns",
          "[sync][collector][v3][workers]") {
    g_blocking_entered = 0;
    g_blocking_release_p = std::promise<void>{};
    g_blocking_release = g_blocking_release_p.get_future().share();
    CollectorTuning tuning;
    // Real-clock wait is the contract under test (a never-returning worker must be abandoned at
    // its limit); bounded at 50 ms.
    tuning.time_limit = std::chrono::milliseconds{50};
    Collector c({{"installed_apps", &kBlockingIa}}, tuning);
    // Releases the parked worker on ANY exit, a failing REQUIRE included (the explicit release
    // below sets `released`, so the guard never sets the promise twice).
    bool released = false;
    const auto release_worker = [&released] {
        if (!released) {
            released = true;
            g_blocking_release_p.set_value();
        }
    };
    const yuzu::test::ScopeExit guard{release_worker};

    const auto first = c.collect();
    REQUIRE(first.has_value());
    const auto s1 = sections_of(first->first);
    const V3Sec* a = find_sec(s1, kFacetApps);
    REQUIRE(a != nullptr);
    CHECK(a->status == "timeout");
    CHECK(a->token == "timeout");
    CHECK(c.workers->outstanding() == 1);     // the abandoned worker is still inside the plugin
    CHECK(g_blocking_entered.load() <= 1);

    // The next pass does not start a second worker: `busy`.
    const auto second = c.collect();
    REQUIRE(second.has_value());
    CHECK(find_sec(sections_of(second->first), kFacetApps)->token == "busy");
    CHECK(c.workers->outstanding() == 1);

    // Release it; the flag clears when the worker physically returns.
    release_worker();
    CHECK(yuzu::agent::drain_collector_workers(*c.workers, std::chrono::seconds{10}, {}));
    CHECK(c.workers->outstanding() == 0);
    CHECK(g_blocking_entered.load() == 1);

    c.reconnect(must_complete_tuning());
    const auto third = c.collect();
    REQUIRE(third.has_value());
    CHECK(find_sec(sections_of(third->first), kFacetApps)->status == "full");
}

TEST_CASE("collector: single-flight is per plugin, so a hung action keeps its siblings out of the plugin",
          "[sync][collector][v3][workers]") {
    g_blocking_entered = 0;
    g_blocking_release_p = std::promise<void>{};
    g_blocking_release = g_blocking_release_p.get_future().share();
    CollectorTuning tuning;
    // Real-clock wait is the contract under test (a hung worker is abandoned at its limit);
    // bounded at 50 ms.
    tuning.time_limit = std::chrono::milliseconds{50};
    Collector c({{"pkg_inventory", &kHungManagersPkg}}, tuning);
    bool released = false;
    const auto release_worker = [&released] {
        if (!released) {
            released = true;
            g_blocking_release_p.set_value();
        }
    };
    const yuzu::test::ScopeExit guard{release_worker};

    const auto first = c.collect();
    REQUIRE(first.has_value());
    const auto s1 = sections_of(first->first);
    const V3Sec* managers = find_sec(s1, "pkg_inventory.managers");
    const V3Sec* packages = find_sec(s1, kFacetPkgs);
    const V3Sec* store = find_sec(s1, "pkg_inventory.store_packages");
    REQUIRE(managers != nullptr);
    REQUIRE(packages != nullptr);
    REQUIRE(store != nullptr);
    // The hung action reports for itself, and each sibling reports for itself: busy, not a second
    // worker in the same plugin.
    CHECK(managers->status == "timeout");
    CHECK(managers->token == "timeout");
    CHECK(packages->status == "timeout");
    CHECK(packages->token == "busy");
    CHECK(store->status == "timeout");
    CHECK(store->token == "busy");
    CHECK(c.workers->outstanding() == 1); // one plugin with a worker, not three
    CHECK(g_blocking_entered.load() <= 1);

    // A later pass is still held out of the plugin entirely.
    const auto second = c.collect();
    REQUIRE(second.has_value());
    CHECK(c.workers->outstanding() == 1);
    CHECK(g_blocking_entered.load() <= 1);

    // Released: the worker returns, the plugin is free, and all three answer in full.
    release_worker();
    CHECK(yuzu::agent::drain_collector_workers(*c.workers, std::chrono::seconds{10}, {}));
    CHECK(c.workers->outstanding() == 0);
    CHECK(g_blocking_entered.load() == 1); // only `managers` was ever entered

    c.reconnect(must_complete_tuning());
    const auto third = c.collect();
    REQUIRE(third.has_value());
    const auto s3 = sections_of(third->first);
    for (const char* facet : {"pkg_inventory.managers", "pkg_inventory.packages",
                              "pkg_inventory.store_packages"}) {
        CAPTURE(facet);
        const V3Sec* sec = find_sec(s3, facet);
        REQUIRE(sec != nullptr);
        CHECK(sec->status == "full");
    }
    CHECK(c.workers->outstanding() == 0);
    CHECK(g_blocking_entered.load() == 4);
}

TEST_CASE("collector: a hung plugin leaves the other plugins' sections reporting in the same pass",
          "[sync][collector][v3][workers]") {
    g_blocking_entered = 0;
    g_blocking_release_p = std::promise<void>{};
    g_blocking_release = g_blocking_release_p.get_future().share();
    reset_fakes();
    g_fake[0].out["list_inventory"] = "inv|alpha|1.0|Acme\n";
    g_fake[3].out["list_inventory"] = "status|list_inventory|supported|-\n";
    // Real-clock wait is the contract under test (a hung worker is abandoned at its limit). This
    // pass mixes the blocking leg with two that must COMPLETE (apps and msi answer at once), so it
    // runs under the must-complete limit: the hang costs that long once, and a scheduling stall on
    // a loaded runner cannot turn an instant answer into a false `timeout`.
    CollectorTuning tuning = must_complete_tuning();
    // pkg_inventory sits BETWEEN the two responders in the action table: a flag shared by every
    // plugin would hold msi_packages out, one keyed by plugin does not.
    Collector c({{"installed_apps", &kFakeIa},
                 {"pkg_inventory", &kHungManagersPkg},
                 {"msi_packages", &kFakeMsi}},
                tuning);
    bool released = false;
    const auto release_worker = [&released] {
        if (!released) {
            released = true;
            g_blocking_release_p.set_value();
        }
    };
    const yuzu::test::ScopeExit guard{release_worker};

    const auto first = c.collect();
    REQUIRE(first.has_value());
    const auto s1 = sections_of(first->first);
    const V3Sec* managers = find_sec(s1, "pkg_inventory.managers");
    const V3Sec* packages = find_sec(s1, kFacetPkgs);
    const V3Sec* store = find_sec(s1, "pkg_inventory.store_packages");
    const V3Sec* apps = find_sec(s1, kFacetApps);
    const V3Sec* msi_sec = find_sec(s1, "msi_packages.list_inventory");
    REQUIRE(managers != nullptr);
    REQUIRE(packages != nullptr);
    REQUIRE(store != nullptr);
    REQUIRE(apps != nullptr);
    REQUIRE(msi_sec != nullptr);
    // The hung plugin and its siblings report for themselves (status-only, so a sibling that was
    // healthy is sent in full once the plugin answers again) ...
    CHECK(managers->status == "timeout");
    CHECK(managers->token == "timeout");
    CHECK(packages->status == "timeout");
    CHECK(packages->token == "busy");
    CHECK(store->status == "timeout");
    CHECK(store->token == "busy");
    // ... and the plugins either side of it are entered and report in full: one hung plugin never
    // costs another its section.
    CHECK(apps->status == "full");
    CHECK(msi_sec->status == "full");
    CHECK(g_fake[0].calls.load() == 1);
    CHECK(g_fake[3].calls.load() == 1);
    CHECK(c.workers->outstanding() == 1);
    CHECK(g_blocking_entered.load() <= 1);

    // Released: the plugin is free and every source answers in full.
    release_worker();
    CHECK(yuzu::agent::drain_collector_workers(*c.workers, std::chrono::seconds{10}, {}));
    CHECK(c.workers->outstanding() == 0);
    c.reconnect(must_complete_tuning());
    const auto second = c.collect();
    REQUIRE(second.has_value());
    const auto s2 = sections_of(second->first);
    for (const char* facet : {kFacetApps, "pkg_inventory.managers", "pkg_inventory.packages",
                              "pkg_inventory.store_packages", "msi_packages.list_inventory"}) {
        CAPTURE(facet);
        const V3Sec* sec = find_sec(s2, facet);
        REQUIRE(sec != nullptr);
        CHECK(sec->status == "full");
    }
    CHECK(c.workers->outstanding() == 0);
}

TEST_CASE("collector: a rejected bounded call is timeout:rejected and its flag is clear at once",
          "[sync][collector][v3][workers]") {
    std::atomic<int> invoked{0};
    CollectorTuning tuning;
    tuning.runner = [&invoked](std::chrono::milliseconds,
                               std::function<yuzu::agent::LocalDispatcher::Result()>)
        -> yuzu::agent::CollectorCallResult {
        // The ceiling (or thread creation) refused: fn() is never invoked and no worker exists.
        ++invoked;
        return {std::nullopt, yuzu::shared::BoundedCallStatus::Rejected};
    };
    Collector c({{"installed_apps", &kFakeIa}}, tuning);
    reset_fakes();
    g_fake[0].out["list_inventory"] = "inv|alpha|1.0|Acme\n";
    const auto got = c.collect();
    REQUIRE(got.has_value());
    const auto secs = sections_of(got->first);
    const V3Sec* a = find_sec(secs, kFacetApps);
    REQUIRE(a != nullptr);
    CHECK(a->status == "timeout");
    CHECK(a->token == "rejected");
    CHECK(invoked.load() == 1);
    CHECK(c.workers->outstanding() == 0); // the ticket died with the never-run closure
    // ...so the next pass is not `busy`: it tries again.
    const auto again = c.collect();
    REQUIRE(again.has_value());
    CHECK(invoked.load() == 2);
    CHECK(find_sec(sections_of(again->first), kFacetApps)->token == "rejected");
}

TEST_CASE("collector: a throw between admission and the bounded call leaves no flag behind",
          "[sync][collector][v3][workers]") {
    // The gap cpp-safety named: the plugin's flag is taken, then the std::function, the string
    // copies or the thread set-up fail under memory pressure before any worker exists. Nothing
    // ran, so nothing could release the flag by hand; the ticket in the closure must.
    int attempts = 0;
    CollectorTuning tuning;
    tuning.runner = [&attempts](std::chrono::milliseconds,
                                std::function<yuzu::agent::LocalDispatcher::Result()> fn)
        -> yuzu::agent::CollectorCallResult {
        if (++attempts == 1)
            throw std::bad_alloc{}; // `fn` (and the ticket it carries) unwinds with the throw
        return {fn(), yuzu::shared::BoundedCallStatus::Completed};
    };
    Collector c({{"installed_apps", &kFakeIa}}, tuning);
    reset_fakes();
    g_fake[0].out["list_inventory"] = "inv|alpha|1.0|Acme\n";
    // In production the sync tick's firewall swallows this; here it surfaces.
    REQUIRE_THROWS_AS(c.collect(), std::bad_alloc);
    CHECK(c.workers->outstanding() == 0); // no flag survives the failed admission
    // The next pass enters the plugin: not `busy`, and the ticket of a completed worker is gone too.
    const auto again = c.collect();
    REQUIRE(again.has_value());
    CHECK(attempts == 2);
    CHECK(find_sec(sections_of(again->first), kFacetApps)->status == "full");
    CHECK(c.workers->outstanding() == 0);
}

#if !defined(_MSC_VER)
// MSVC's default /EHsc model treats a call through a C-linkage function type as nothrow, so a
// C++ exception leaving a plugin's `execute` is not a contract the collector's catch can hold on
// Windows (nor is it on any OS for a real plugin across the ABI); the catch is a backstop. The
// backstop is pinned where the toolchain lets a fake throw through the pointer.
namespace {
int throwing_execute(YuzuCommandContext* /*ctx*/, const char* /*action*/,
                     const YuzuParam* /*params*/, std::size_t /*param_count*/) {
    ++g_blocking_entered;
    throw std::runtime_error("plugin fault");
}
const YuzuPluginDescriptor kThrowingIa = {YUZU_PLUGIN_ABI_VERSION, "installed_apps", "1.0.0",
                                          "test fake", kBlockingActions, nullptr, nullptr,
                                          throwing_execute, nullptr};
} // namespace

TEST_CASE("collector: a plugin whose execute throws is constrained rc=-1 and leaves no flag",
          "[sync][collector][v3][workers]") {
    g_blocking_entered = 0;
    Collector c({{"installed_apps", &kThrowingIa}}, must_complete_tuning());
    const auto got = c.collect();
    REQUIRE(got.has_value());
    const auto secs = sections_of(got->first); // named: `a` points into it
    const V3Sec* a = find_sec(secs, kFacetApps);
    REQUIRE(a != nullptr);
    CHECK(a->status == "constrained");
    CHECK(a->token == "rc=-1");
    CHECK(g_blocking_entered.load() == 1);
    CHECK(c.workers->outstanding() == 0); // the ticket's local in the worker ended the flag on the throw
    // ...so the plugin is entered again on the next pass outside the cooldown (a constrained
    // answer is cached like any other; only a timeout is not).
    c.pass_cooldown();
    const auto again = c.collect();
    REQUIRE(again.has_value());
    CHECK(g_blocking_entered.load() == 2);
    CHECK(c.workers->outstanding() == 0);
}
#endif

TEST_CASE("collector: a FULL answer whose typed status is not OK is constrained, never rows",
          "[sync][collector][v3][completeness]") {
    // No in-tree sync-source action pairs a non-OK status with FULL (windows_optional_features
    // `info` does, and the collector never reads it); the gate is on both so a future one cannot
    // ship rows the plugin itself says it could not read cleanly.
    reset_fakes();
    g_fake[0].out["list_inventory"] = "inv|alpha|1.0|Acme\n";
    SECTION("with a provenance token: the token") {
        g_fake[0].result_status["list_inventory"] = {YUZU_RESULT_STATUS_CONSTRAINED,
                                                     YUZU_RESULT_COMPLETENESS_FULL,
                                                     "installed_apps:hive_read_failed"};
        const auto s = section_of({{"installed_apps", &kFakeIa}}, kFacetApps);
        REQUIRE(s.has_value());
        CHECK(s->status == "constrained");
        CHECK(s->token == "installed_apps:hive_read_failed");
        CHECK(s->adds.empty());
    }
    SECTION("without one: `status`") {
        g_fake[0].result_status["list_inventory"] = {YUZU_RESULT_STATUS_UNAVAILABLE,
                                                     YUZU_RESULT_COMPLETENESS_FULL, ""};
        const auto s = section_of({{"installed_apps", &kFakeIa}}, kFacetApps);
        REQUIRE(s.has_value());
        CHECK(s->status == "constrained");
        CHECK(s->token == "status");
    }
    SECTION("OK and FULL: the rows") {
        const auto s = section_of({{"installed_apps", &kFakeIa}}, kFacetApps);
        REQUIRE(s.has_value());
        CHECK(s->status == "full");
        CHECK(s->adds.size() == 1);
    }
}

TEST_CASE("the teardown barrier waits the grace for outstanding workers, then escalates",
          "[sync][collector][v3][workers]") {
    CollectorWorkers w;
    SECTION("none outstanding: returns at once without escalating") {
        bool stuck = false;
        CHECK(yuzu::agent::drain_collector_workers(w, std::chrono::seconds{30},
                                                   [&](std::size_t) { stuck = true; }));
        CHECK_FALSE(stuck);
    }
    SECTION("one outstanding past the grace: the escalation hook runs with the count") {
        // Real-clock wait is the contract under test (the barrier gives up after its grace);
        // bounded at 60 ms.
        REQUIRE(w.try_begin("installed_apps"));
        std::size_t seen = 0;
        CHECK_FALSE(yuzu::agent::drain_collector_workers(w, std::chrono::milliseconds{60},
                                                         [&](std::size_t n) { seen = n; }));
        CHECK(seen == 1);
        w.end("installed_apps");
        CHECK(yuzu::agent::drain_collector_workers(w, std::chrono::milliseconds{60}, {}));
    }
    SECTION("single flight: a plugin cannot be begun twice until it ends") {
        CHECK(w.try_begin("pkg_inventory"));
        CHECK_FALSE(w.try_begin("pkg_inventory"));
        CHECK(w.try_begin("runtimes"));
        CHECK(w.outstanding() == 2);
        w.end("pkg_inventory");
        CHECK(w.try_begin("pkg_inventory"));
    }
    SECTION("a ticket holds the flag while any copy lives and ends it with the last one") {
        auto shared = std::make_shared<CollectorWorkers>();
        auto t = CollectorWorkers::admit(shared, "installed_apps");
        REQUIRE(static_cast<bool>(t));
        CHECK_FALSE(static_cast<bool>(CollectorWorkers::admit(shared, "installed_apps")));
        CHECK(shared->outstanding() == 1);
        {
            auto copy = t; // a std::function copy of the closure would do this
            t = CollectorWorkers::Ticket{};
            CHECK(shared->outstanding() == 1);
        }
        CHECK(shared->outstanding() == 0);
        CHECK(static_cast<bool>(CollectorWorkers::admit(shared, "installed_apps")));
        CHECK(shared->outstanding() == 0); // the temporary's ticket ended at the semicolon
    }
}

// ============================================================================
// SAM-15: the scheduler hooks (on_force_full, wants_blob, on_ack, has_more, prefix nack)
// ============================================================================

namespace {

// A sectioned source that records the order the scheduler drives it in.
struct HookSource {
    std::vector<std::string> events;
    std::string hash = "h1";
    std::string blob = "b1";
    bool wants = false;
    bool more = false;
    SyncSource src;

    HookSource() {
        src.name = "installed_software";
        src.interval = std::chrono::seconds{86400};
        src.on_force_full = [this] { events.push_back("force"); };
        src.collect = [this]() -> std::optional<std::pair<std::string, std::string>> {
            events.push_back("collect");
            return std::make_pair(blob, hash);
        };
        src.wants_blob = [this] { return wants; };
        src.has_more = [this] { return more; };
        src.on_ack = [this](const std::vector<std::string>& tokens) {
            std::string e = "ack";
            for (const auto& t : tokens)
                e += ":" + t;
            events.push_back(e);
        };
    }
};

struct HookRig {
    std::map<std::string, std::string> kv;
    HookSource hs;
    std::vector<std::string> need; // what the server answers
    int sends = 0;
    bool last_blob = false;
    SyncScheduler sched;

    HookRig()
        : sched(
              "agent-1",
              [this](const std::string& k) {
                  const auto it = kv.find(k);
                  return it == kv.end() ? std::string{} : it->second;
              },
              [this](const std::string& k, const std::string& v) { kv[k] = v; },
              [this](const std::vector<std::pair<std::string, std::string>>&,
                     const std::vector<std::pair<std::string, std::string>>& blobs)
                  -> std::optional<std::vector<std::string>> {
                  ++sends;
                  last_blob = !blobs.empty();
                  return need;
              }) {
        sched.add_source(hs.src);
    }
    // The first send: past the startup jitter. Returns the clock.
    std::int64_t first_send() {
        sched.tick(1000);
        sched.tick(1000 + 700);
        REQUIRE(sends == 1);
        return 1700;
    }
};

} // namespace

TEST_CASE("SyncScheduler: first contact sends the blob without on_force_full (a facet with no "
          "acknowledged set is full by the source's own rule), and ack follows the send",
          "[sync][scheduler][v3]") {
    HookRig r;
    r.first_send();
    CHECK(r.last_blob);
    CHECK(r.hs.events == std::vector<std::string>{"collect", "ack"}); // no "force"
}

TEST_CASE("SyncScheduler: an unchanged pass neither forces nor sends a blob; wants_blob forces the blob",
          "[sync][scheduler][v3]") {
    HookRig r;
    std::int64_t t = r.first_send();
    r.hs.events.clear();
    t = live_advance(r.sched, t, t + 86400 + 1, [&] { return r.sends == 2; });
    REQUIRE(r.sends == 2);
    CHECK_FALSE(r.last_blob);
    CHECK(r.hs.events == std::vector<std::string>{"collect", "ack"}); // no force: not due

    // The hash did not move, but the source emitted a section (a status or token changed).
    r.hs.wants = true;
    r.hs.events.clear();
    t = live_advance(r.sched, t, t + 86400 + 1, [&] { return r.sends == 3; });
    REQUIRE(r.sends == 3);
    CHECK(r.last_blob);
}

TEST_CASE("SyncScheduler: request_now forces the source, so the send carries a full payload",
          "[sync][scheduler][v3]") {
    HookRig r;
    std::int64_t t = r.first_send();
    r.hs.events.clear();
    REQUIRE(r.sched.request_now("installed_software") == std::vector<std::string>{"installed_software"});
    r.sched.tick(t + 10);
    REQUIRE(r.sends == 2);
    CHECK(r.last_blob);
    CHECK(r.hs.events == std::vector<std::string>{"force", "collect", "ack"});
}

TEST_CASE("SyncScheduler: the weekly floor calls on_force_full before collect", "[sync][scheduler][v3]") {
    HookRig r;
    std::int64_t t = r.first_send();
    r.hs.events.clear();
    // Seven days of unchanged hash-only passes, then the floor falls due.
    const auto forced = [&] {
        return std::find(r.hs.events.begin(), r.hs.events.end(), "force") != r.hs.events.end();
    };
    t = live_advance(r.sched, t, t + 8 * 86400, forced);
    const auto it = std::find(r.hs.events.begin(), r.hs.events.end(), "force");
    REQUIRE(it != r.hs.events.end());
    REQUIRE(it + 1 != r.hs.events.end());
    CHECK(*(it + 1) == "collect"); // told BEFORE it collects
    CHECK(r.last_blob);            // and the floor send carries the payload
}

TEST_CASE("SyncScheduler: a whole-source nack forces every section full next; a section nack does not",
          "[sync][scheduler][v3]") {
    HookRig r;
    std::int64_t t = r.first_send();

    // A per-section nack token: the source is nacked and the token reaches on_ack...
    r.hs.events.clear();
    r.hs.wants = true;
    r.need = {"installed_software:runtimes.python"};
    t = live_advance(r.sched, t, t + 86400 + 1, [&] { return r.sends == 2; });
    REQUIRE(r.sends == 2);
    CHECK(r.hs.events.back() == "ack:installed_software:runtimes.python");
    // ...but the scheduler does not force EVERY section full for it: the source resends the one.
    r.need = {};
    r.hs.events.clear();
    t = live_advance(r.sched, t, t + 1000, [&] { return r.sends == 3; });
    REQUIRE(r.sends == 3);
    CHECK(r.hs.events.front() == "collect"); // no "force"

    // The whole-source token DOES force: on_force_full runs before the next collect.
    r.need = {"installed_software"};
    r.hs.events.clear();
    t = live_advance(r.sched, t, t + 86400 + 1, [&] { return r.sends == 4; });
    REQUIRE(r.sends == 4);
    CHECK(r.hs.events.back() == "ack:installed_software");
    r.need = {};
    r.hs.events.clear();
    t = live_advance(r.sched, t, t + 1000, [&] { return r.sends == 5; });
    REQUIRE(r.sends == 5);
    CHECK(r.hs.events == std::vector<std::string>{"force", "collect", "ack"});
    CHECK(r.last_blob);
}

TEST_CASE("SyncScheduler: a section nack consumes an owed force and leaves the hash unacknowledged",
          "[sync][scheduler][v3]") {
    HookRig r;
    // A never-acknowledged hash: the first send is nacked for one section only.
    r.need = {"installed_software:runtimes.python"};
    std::int64_t t = r.first_send();
    CHECK(r.hs.events == std::vector<std::string>{"collect", "ack:installed_software:runtimes.python"});

    // The operator forces the source on top of it; this send is nacked for one section again.
    r.hs.events.clear();
    REQUIRE(r.sched.request_now("installed_software") == std::vector<std::string>{"installed_software"});
    r.sched.tick(t + 10);
    REQUIRE(r.sends == 2);
    CHECK(r.hs.events ==
          std::vector<std::string>{"force", "collect", "ack:installed_software:runtimes.python"});

    // The forced blob was delivered and attributed per section, so the force is spent: the retry
    // is the source's own (its persisted need_full), not another blanket force. The hash is still
    // unacknowledged, so the blob goes.
    r.need = {};
    r.hs.events.clear();
    t = live_advance(r.sched, t + 10, t + 1000, [&] { return r.sends == 3; });
    REQUIRE(r.sends == 3);
    CHECK(r.last_blob);
    CHECK(r.hs.events == std::vector<std::string>{"collect", "ack"});
}

TEST_CASE("SyncScheduler: a token that merely starts with the source name, or names another source, "
          "is not this source's nack",
          "[sync][scheduler][v3]") {
    HookRig r;
    std::int64_t t = r.first_send();
    r.hs.events.clear();
    r.need = {"device_ci:x", "installed_software_extra", "installed_softwar"};
    t = live_advance(r.sched, t, t + 86400 + 1, [&] { return r.sends == 2; });
    REQUIRE(r.sends == 2);
    CHECK(r.hs.events.back() == "ack"); // delivered with no tokens: a clean acknowledgement
}

TEST_CASE("SyncScheduler: a source that left part of its payload comes back at the minimum tick",
          "[sync][scheduler][v3]") {
    HookRig r;
    r.hs.more = true;
    std::int64_t t = r.first_send();
    // Not the next daily slot: kMinTickSeconds after the clean acknowledgement.
    r.sched.tick(t + SyncScheduler::kMinTickSeconds.count() - 1);
    CHECK(r.sends == 1);
    r.hs.hash = "h2"; // the rest of the payload arrived in the held set
    r.hs.more = false;
    r.sched.tick(t + SyncScheduler::kMinTickSeconds.count());
    CHECK(r.sends == 2);
    CHECK(r.last_blob);
    // ...and with nothing left it settles back to its regular cadence.
    r.sched.tick(t + 2 * SyncScheduler::kMinTickSeconds.count() + 5);
    CHECK(r.sends == 2);
}

TEST_CASE("SyncScheduler + installed_software: a forced send always carries a full section per facet "
          "(never a header-only blob)",
          "[sync][scheduler][collector][v3]") {
    fake_all_supported();
    Collector c(every_plugin());
    SyncSource src = c.src;
    src.window.reset(); // plain phase-slot cadence: this case is about the blob, not the window
    std::vector<std::string> blobs_sent;
    std::vector<std::string> hashes_sent;
    SyncScheduler sched(
        "agent-1",
        [&](const std::string& k) {
            const auto it = c.kv.find(k);
            return it == c.kv.end() ? std::string{} : it->second;
        },
        [&](const std::string& k, const std::string& v) { c.kv[k] = v; },
        [&](const std::vector<std::pair<std::string, std::string>>& hashes,
            const std::vector<std::pair<std::string, std::string>>& blobs)
            -> std::optional<std::vector<std::string>> {
            for (const auto& h : hashes)
                hashes_sent.push_back(h.second);
            blobs_sent.push_back(blobs.empty() ? std::string{} : blobs.front().second);
            return std::vector<std::string>{};
        });
    sched.add_source(src);

    sched.tick(1000);
    sched.tick(1700);
    REQUIRE(blobs_sent.size() == 1);
    CHECK(full_sections(blobs_sent[0]) == 11); // first contact: every facet in full

    c.settle_components(); // the component facet's one answer after its hold (no plugin here)
    c.pass_cooldown();
    std::int64_t t = live_advance(sched, 1700, 1700 + 86400 + 1, [&] { return blobs_sent.size() == 2; });
    REQUIRE(blobs_sent.size() == 2);
    CHECK(blobs_sent[1].empty()); // nothing changed: the hash alone
    CHECK(hashes_sent[1] == hashes_sent[0]);

    // A forced "Sync now": the source is told, so every facet is full and the blob is never empty.
    REQUIRE(sched.request_now("installed_software").size() == 1);
    sched.tick(t + 5);
    REQUIRE(blobs_sent.size() == 3);
    REQUIRE_FALSE(blobs_sent[2].empty());
    CHECK(full_sections(blobs_sent[2]) == 11);
}

TEST_CASE("SyncScheduler + installed_software: a per-facet nack before any clean acknowledgement "
          "resends only the nacked facet and sends the deferred section next",
          "[sync][scheduler][collector][v3]") {
    fake_all_supported();
    // 24,000 rows over two facets: 12,000 `+` per facet, 20,000 per call, so the second facet is
    // deferred out of the first call. The other pkg_inventory facets are small.
    g_fake[0].out["list_inventory"] = inv_lines(12000);
    std::string formulae = supported_status("packages") + "\n";
    for (int i = 0; i < 12000; ++i)
        formulae += pkg::format_package_row("f" + std::to_string(i), "1.0", pkg::PackageKind::formula) + "\n";
    g_fake[1].out["packages"] = formulae;
    Collector c({{"installed_apps", &kFakeIa}, {"pkg_inventory", &kFakePkg}});
    SyncSource src = c.src;
    src.window.reset(); // plain phase-slot cadence: this case is about the nack, not the window

    std::vector<std::string> blobs_sent;
    std::vector<std::string> need;
    SyncScheduler sched(
        "agent-1",
        [&](const std::string& k) {
            const auto it = c.kv.find(k);
            return it == c.kv.end() ? std::string{} : it->second;
        },
        [&](const std::string& k, const std::string& v) { c.kv[k] = v; },
        [&](const std::vector<std::pair<std::string, std::string>>&,
            const std::vector<std::pair<std::string, std::string>>& blobs)
            -> std::optional<std::vector<std::string>> {
            blobs_sent.push_back(blobs.empty() ? std::string{} : blobs.front().second);
            return need;
        });
    sched.add_source(src);

    // First contact: apps and the two small pkg_inventory facets go; packages is deferred. The
    // server nacks only `pkg_inventory.managers`.
    need = {"installed_software:pkg_inventory.managers"};
    sched.tick(1000);
    sched.tick(1700);
    REQUIRE(blobs_sent.size() == 1);
    const auto s1 = sections_of(blobs_sent[0]);
    REQUIRE(find_sec(s1, kFacetApps) != nullptr);
    CHECK(find_sec(s1, kFacetApps)->status == "full");
    CHECK(find_sec(s1, kFacetPkgs) == nullptr); // deferred
    CHECK(c.src.has_more());
    // Not a complete acknowledgement: no report hash is recorded as acknowledged.
    const std::string last_hash_key = SyncScheduler::kv_key("installed_software", "last_hash");
    CHECK(c.kv[last_hash_key].empty());

    // The retry (after the nack backoff) is the nacked facet in full and the deferred section in
    // full. The acknowledged apps facet is NOT resent: without a blanket force it is unchanged.
    need = {};
    live_advance(sched, 1700, 1700 + 1000, [&] { return blobs_sent.size() == 2; });
    REQUIRE(blobs_sent.size() == 2);
    const auto s2 = sections_of(blobs_sent[1]);
    CHECK(find_sec(s2, kFacetApps) == nullptr);
    REQUIRE(find_sec(s2, "pkg_inventory.managers") != nullptr);
    CHECK(find_sec(s2, "pkg_inventory.managers")->status == "full");
    REQUIRE(find_sec(s2, kFacetPkgs) != nullptr);
    CHECK(find_sec(s2, kFacetPkgs)->status == "full");
    CHECK(find_sec(s2, kFacetPkgs)->adds.size() == 12000);
    CHECK_FALSE(c.src.has_more());

    // A clean acknowledgement ends the window: nothing more is owed.
    CHECK_FALSE(c.kv[last_hash_key].empty());
}

// ---------------------------------------------------------------------------
// SAM-39: fleet collection settings. The cadence the scheduler applies (a multi-day interval on a
// windowed source, re-placement on a change) and the collector switches. Fake clock and fake zone:
// no sleep, no process.
// ---------------------------------------------------------------------------

namespace {

using yuzu::agent::CollectorEnabledSet;
using yuzu::agent::LocalClock;
using yuzu::agent::SyncWindow;

constexpr std::int64_t kDaySecs = 86400;
constexpr const char* kSam39Source = "installed_software";

// A zone `before_s` seconds ahead of UTC until the instant `at`, `after_s` from then on: the
// two edges of daylight time. from_local picks the earlier instant of an ambiguous local time and
// resolves one that does not exist (a spring gap) forward, as the LocalClock contract requires.
LocalClock edge_clock(std::int64_t at, int before_s, int after_s) {
    const auto offset_at = [=](std::int64_t t) { return t < at ? before_s : after_s; };
    const LocalClock utc = utc_clock();
    LocalClock clock;
    clock.to_local = [=](std::int64_t t) { return utc.to_local(t + offset_at(t)); };
    clock.from_local = [=](const std::tm& l) {
        const std::int64_t naive = utc.from_local(l); // the local fields read as UTC
        for (const int off : {std::max(before_s, after_s), std::min(before_s, after_s)}) {
            if (offset_at(naive - off) == off)
                return naive - off;
        }
        return naive - std::min(before_s, after_s);
    };
    return clock;
}

std::int64_t local_day(const LocalClock& clock, std::int64_t t) {
    namespace c = std::chrono;
    const std::tm l = clock.to_local(t);
    return c::sys_days{c::year{l.tm_year + 1900} / c::month{static_cast<unsigned>(l.tm_mon + 1)} /
                       c::day{static_cast<unsigned>(l.tm_mday)}}
        .time_since_epoch()
        .count();
}

int local_minutes(const LocalClock& clock, std::int64_t t) {
    const std::tm l = clock.to_local(t);
    return l.tm_hour * 60 + l.tm_min;
}

// ONE source named installed_software, driven the way the agent's sync loop drives it: tick, then
// sleep what tick() asks for. `now` is what the sender and collector see.
struct CadenceRig {
    std::map<std::string, std::string> kv;
    std::vector<std::int64_t> syncs;   // the time of every report
    std::vector<bool> had_blob;        // ...and whether it carried the blob (a forced send does)
    std::vector<std::int64_t> collects;
    std::int64_t now{0};
    bool skip{false};
    LocalClock clock;
    std::unique_ptr<SyncScheduler> sched;

    explicit CadenceRig(LocalClock c = utc_clock()) : clock(std::move(c)) { reset_scheduler(); }

    void reset_scheduler() { // a restart: a new scheduler over the persisted KV
        sched = std::make_unique<SyncScheduler>(
            "agent-sam39",
            [this](const std::string& k) {
                const auto it = kv.find(k);
                return it == kv.end() ? std::string{} : it->second;
            },
            [this](const std::string& k, const std::string& v) { kv[k] = v; },
            [this](const std::vector<std::pair<std::string, std::string>>&,
                   const std::vector<std::pair<std::string, std::string>>& blobs)
                -> std::optional<std::vector<std::string>> {
                syncs.push_back(now);
                had_blob.push_back(!blobs.empty());
                return std::vector<std::string>{};
            },
            clock);
    }
    void add(std::chrono::seconds interval, std::optional<SyncWindow> window,
             bool skip_backoff = false) {
        SyncSource src;
        src.name = kSam39Source;
        src.interval = interval;
        src.window = window;
        src.skip_backoff = skip_backoff;
        src.collect = [this]() -> std::optional<std::pair<std::string, std::string>> {
            collects.push_back(now);
            if (skip)
                return std::nullopt;
            return std::make_pair(std::string{"blob"}, std::string{"hash"});
        };
        sched->add_source(std::move(src));
    }
    void run(std::int64_t from, std::int64_t end) {
        for (now = from; now <= end;)
            now += sched->tick(now).count();
    }
    // One tick at `t`, no sleeping.
    void tick_at(std::int64_t t) {
        now = t;
        (void)sched->tick(now);
    }
    std::int64_t next_fire() const {
        return std::stoll(kv.at(std::string{"sync."} + kSam39Source + ".next_fire"));
    }
    std::string kv_of(const char* field) const {
        return kv.at(std::string{"sync."} + kSam39Source + "." + field);
    }
};

const std::chrono::seconds k7d{7 * kDaySecs};
const std::chrono::seconds k2d{2 * kDaySecs};
const std::chrono::seconds k1d{kDaySecs};
const SyncWindow kNight{60, 300};

} // namespace

TEST_CASE("SAM-39: a seven-day interval with a window syncs on days 0, 7 and 14 only, at the slot",
          "[sync][scheduler][collection_settings]") {
    CadenceRig r;
    r.add(k7d, kNight);
    r.run(kNoon, kNoon + 15 * kDaySecs);
    REQUIRE(r.syncs.size() == 3);
    const std::int64_t day0 = kNoon / kDaySecs;
    CHECK(r.syncs[0] / kDaySecs == day0); // first contact: the start-up spread
    for (std::size_t i = 1; i < 3; ++i) {
        INFO("sync " << i);
        CHECK(r.syncs[i] / kDaySecs == day0 + 7 * static_cast<std::int64_t>(i));
        CHECK(utc_minutes(r.syncs[i]) >= 60);
        CHECK(utc_minutes(r.syncs[i]) < 300);
    }
    CHECK(r.syncs[2] - r.syncs[1] == 7 * kDaySecs); // the same slot, one interval on
}

TEST_CASE("SAM-39: a two-day interval with a window syncs on alternate days",
          "[sync][scheduler][collection_settings]") {
    CadenceRig r;
    r.add(k2d, kNight);
    r.run(kNoon, kNoon + 15 * kDaySecs);
    REQUIRE(r.syncs.size() == 8); // days 0, 2, ... 14
    const std::int64_t day0 = kNoon / kDaySecs;
    for (std::size_t i = 1; i < r.syncs.size(); ++i) {
        INFO("sync " << i);
        CHECK(r.syncs[i] / kDaySecs == day0 + 2 * static_cast<std::int64_t>(i));
        CHECK(utc_minutes(r.syncs[i]) >= 60);
        CHECK(utc_minutes(r.syncs[i]) < 300);
    }
}

TEST_CASE("SAM-39: an interval of a day keeps the merged placement exactly",
          "[sync][scheduler][collection_settings]") {
    CadenceRig r;
    r.add(k1d, kNight);
    r.run(kNoon, kNoon + 5 * kDaySecs);
    REQUIRE(r.syncs.size() == 6); // days 0..5
    for (std::size_t i = 2; i < r.syncs.size(); ++i)
        CHECK(r.syncs[i] - r.syncs[i - 1] == kDaySecs);
}

TEST_CASE("SAM-39: a fall-back or spring-forward day does not pull a multi-day fire a day early",
          "[sync][scheduler][collection_settings]") {
    struct Edge {
        const char* name;
        std::int64_t at;
        int before, after;
        std::int64_t start; // noon UTC, a few days before the edge
    };
    // 2026-10-25 01:00Z: Europe/London falls back; 2026-03-29 01:00Z it springs forward.
    for (const Edge& e : {Edge{"fall back", 1'792'890'000, 3600, 0, 1'792'497'600},
                          Edge{"spring forward", 1'774'746'000, 0, 3600, 1'774'353'600}}) {
        const LocalClock zone = edge_clock(e.at, e.before, e.after);
        for (const auto interval : {k7d, k2d}) {
            for (const std::int64_t shift : {std::int64_t{0}, kDaySecs}) { // the edge falls on either parity of a 2-day run
                CadenceRig r(zone);
                r.add(interval, kNight);
                r.run(e.start + shift, e.start + shift + 16 * kDaySecs);
                INFO(e.name << " interval " << interval.count() << "s start +" << shift);
                REQUIRE(r.syncs.size() >= 3);
                const std::int64_t step = interval.count() / kDaySecs;
                for (std::size_t i = 1; i < r.syncs.size(); ++i) {
                    INFO("sync " << i);
                    CHECK(local_day(zone, r.syncs[i]) - local_day(zone, r.syncs[i - 1]) == step);
                    CHECK(local_minutes(zone, r.syncs[i]) >= 60);
                    CHECK(local_minutes(zone, r.syncs[i]) < 300);
                }
            }
        }
    }
}

TEST_CASE("SAM-39: a fire five days ahead is not re-armed by catch-up on a seven-day interval",
          "[sync][scheduler][collection_settings]") {
    const auto persist = [](CadenceRig& r, std::int64_t next_fire) {
        r.kv["sync.installed_software.next_fire"] = std::to_string(next_fire);
        r.kv["sync.installed_software.last_hash"] = "hash";
        r.kv["sync.installed_software.last_full"] = std::to_string(kNoon);
        r.kv["sync.installed_software.force_full"] = "0";
    };
    SECTION("seven days: five days ahead is left alone") {
        CadenceRig r;
        persist(r, kNoon + 5 * kDaySecs);
        r.add(k7d, kNight);
        r.tick_at(kNoon);
        CHECK(r.syncs.empty());
        CHECK(r.next_fire() == kNoon + 5 * kDaySecs);
    }
    SECTION("seven days: a fire beyond an interval and a day is still implausible") {
        CadenceRig r;
        persist(r, kNoon + 9 * kDaySecs);
        r.add(k7d, kNight);
        r.tick_at(kNoon);
        CHECK(r.next_fire() >= kNoon);
        CHECK(r.next_fire() < kNoon + SyncScheduler::kCatchUpWindow.count());
    }
    SECTION("two days: the bound grows with the interval, and no further") {
        CadenceRig r;
        persist(r, kNoon + 2 * kDaySecs + kDaySecs / 2);
        r.add(k2d, kNight);
        r.tick_at(kNoon);
        CHECK(r.next_fire() == kNoon + 2 * kDaySecs + kDaySecs / 2);
        CadenceRig far;
        persist(far, kNoon + 3 * kDaySecs + 1);
        far.add(k2d, kNight);
        far.tick_at(kNoon);
        CHECK(far.next_fire() < kNoon + SyncScheduler::kCatchUpWindow.count());
    }
}

TEST_CASE("SAM-39: a skipped run on a multi-day interval retries in the next daily window",
          "[sync][scheduler][collection_settings]") {
    CadenceRig r;
    r.skip = true;
    r.add(k7d, kNight, /*skip_backoff=*/true);
    r.run(kNoon, kNoon + 4 * kDaySecs);
    REQUIRE(r.collects.size() >= 5);
    for (std::size_t i = 1; i < r.collects.size(); ++i) {
        INFO("collect " << i);
        CHECK(r.collects[i] - r.collects[i - 1] <= kDaySecs); // never an interval later
    }
    CHECK(r.syncs.empty());
}

TEST_CASE("SAM-39: apply_settings forces nothing; an identical re-apply changes nothing",
          "[sync][scheduler][collection_settings]") {
    CadenceRig r;
    r.add(k7d, kNight);
    r.run(kNoon, kNoon + 3600);
    REQUIRE(r.syncs.size() == 1);
    const std::int64_t fire = r.next_fire();
    const std::string kv_before = r.kv_of("force_full") + "|" + r.kv_of("last_hash");

    // The same values the source already runs on, from another thread's point of view.
    r.sched->apply_settings(kSam39Source, k7d, kNight);
    r.tick_at(kNoon + 7200);
    CHECK(r.syncs.size() == 1); // no immediate sync
    CHECK(r.next_fire() == fire);
    CHECK(r.kv_of("force_full") + "|" + r.kv_of("last_hash") == kv_before);
    CHECK(r.kv_of("force_full") == "0");

    // A different value is applied, and still forces nothing.
    r.sched->apply_settings(kSam39Source, k2d, kNight);
    r.tick_at(kNoon + 7200 + 900);
    CHECK(r.syncs.size() == 1);
    CHECK(r.kv_of("force_full") == "0");
    CHECK(r.collects.size() == 1);
}

TEST_CASE("SAM-39: apply_settings is by source name and ignores an unknown one",
          "[sync][scheduler][collection_settings]") {
    CadenceRig r;
    r.add(k7d, kNight);
    r.run(kNoon, kNoon + 3600);
    const std::int64_t fire = r.next_fire();
    r.sched->apply_settings("no_such_source", k1d, std::nullopt);
    r.tick_at(kNoon + 7200);
    CHECK(r.next_fire() == fire);
}

TEST_CASE("SAM-39: shortening seven days to one re-places a future fire to the agent's next slot",
          "[sync][scheduler][collection_settings]") {
    CadenceRig r;
    r.add(k7d, kNight);
    r.run(kNoon, kNoon + 3600);
    REQUIRE(r.syncs.size() == 1);
    const std::int64_t day7_fire = r.next_fire();
    REQUIRE(day7_fire / kDaySecs == kNoon / kDaySecs + 7);
    const std::int64_t slot = day7_fire % kDaySecs; // this agent's stable moment in the window

    const std::int64_t t = kNoon + kDaySecs; // day 1, 12:00
    r.sched->apply_settings(kSam39Source, k1d, kNight);
    r.tick_at(t);
    CHECK(r.next_fire() == (t / kDaySecs + 1) * kDaySecs + slot); // tomorrow's slot
    CHECK(r.syncs.size() == 1);                                   // nothing fired

    // ...and the daily cadence then holds.
    r.run(t, kNoon + 3 * kDaySecs + 6 * 3600);
    CHECK(r.syncs.size() == 3); // days 2 and 3
    CHECK(r.syncs[2] - r.syncs[1] == kDaySecs);
}

TEST_CASE("SAM-39: lengthening never moves a fire earlier than the agent's next slot",
          "[sync][scheduler][collection_settings]") {
    CadenceRig r;
    r.add(k1d, kNight);
    r.run(kNoon, kNoon + 3600);
    REQUIRE(r.syncs.size() == 1);
    const std::int64_t tomorrow = r.next_fire();
    REQUIRE(tomorrow / kDaySecs == kNoon / kDaySecs + 1);

    r.sched->apply_settings(kSam39Source, k7d, kNight);
    r.tick_at(kNoon + 7200);
    CHECK(r.next_fire() == tomorrow); // not earlier, and the due slot still fires
    r.run(kNoon + 7200, tomorrow + 3600);
    REQUIRE(r.syncs.size() == 2);
    // The sync after that is a seven-day interval on.
    CHECK(r.next_fire() / kDaySecs == tomorrow / kDaySecs + 7);
    CHECK(r.next_fire() % kDaySecs == tomorrow % kDaySecs);
}

TEST_CASE("SAM-39: a window change re-places a future fire into the new window",
          "[sync][scheduler][collection_settings]") {
    CadenceRig r;
    r.add(k1d, kNight);
    r.run(kNoon, kNoon + 3600);
    REQUIRE(r.syncs.size() == 1);
    r.sched->apply_settings(kSam39Source, k1d, SyncWindow{600, 720});
    r.tick_at(kNoon + 7200);
    CHECK(utc_minutes(r.next_fire()) >= 600);
    CHECK(utc_minutes(r.next_fire()) < 720);
    CHECK(r.next_fire() > kNoon + 7200);
    CHECK(r.next_fire() - (kNoon + 7200) <= kDaySecs);
}

TEST_CASE("SAM-39: a fire already due is left alone when settings arrive",
          "[sync][scheduler][collection_settings]") {
    CadenceRig r;
    r.kv["sync.installed_software.next_fire"] = std::to_string(kNoon - 10);
    r.kv["sync.installed_software.last_hash"] = "hash";
    r.kv["sync.installed_software.last_full"] = std::to_string(kNoon);
    r.kv["sync.installed_software.force_full"] = "0";
    r.add(k1d, kNight);
    r.sched->apply_settings(kSam39Source, k7d, kNight);
    r.tick_at(kNoon);
    REQUIRE(r.syncs.size() == 1); // it went, in this tick, as it was owed
    CHECK(r.syncs[0] == kNoon);
    CHECK(r.next_fire() / kDaySecs == kNoon / kDaySecs + 7); // and the new interval placed the next
}

TEST_CASE("SAM-39: a restart with stored settings keeps the persisted next_fire",
          "[sync][scheduler][collection_settings]") {
    CadenceRig r;
    r.add(k7d, kNight);
    r.run(kNoon, kNoon + 3600);
    REQUIRE(r.syncs.size() == 1);
    const std::int64_t fire = r.next_fire(); // ~six and a half days ahead

    // The agent builds the source from the stored settings BEFORE publishing the scheduler: the
    // interval and window are on the source, nothing is re-placed.
    r.reset_scheduler();
    r.add(k7d, kNight);
    r.tick_at(kNoon + 7200);
    CHECK(r.next_fire() == fire);
    CHECK(r.syncs.size() == 1);
}

// --- the collector switches ---

TEST_CASE("SAM-39: a switched-off collector reports a disabled section and is not dispatched",
          "[sync][collector][collection_settings]") {
    fake_windows();
    Collector c(all_plugins(), must_complete_tuning());

    // Golden vector B, applied as sent: the registered-apps collector is off.
    const auto b = yuzu::agent::parse_settings_command(std::map<std::string, std::string>{
        {"version", "99e0dc3e698549c6cb149543982d0753c6401cbbd5408c29c060d767b3724561"},
        {"document", "v1\ninterval=86400\nwindow=none\ntz=\n"
                     "plugin.installed_apps=0\nplugin.middleware=1\nplugin.msi_packages=1\n"
                     "plugin.pkg_inventory=1\nplugin.runtimes=1\n"
                     "plugin.windows_optional_features=1\n"}});
    REQUIRE(b.has_value());
    c.enabled->set(b->plugins);

    const auto got = c.collect();
    REQUIRE(got.has_value());
    CHECK(g_fake[0].calls == 0); // installed_apps was never dispatched
    const auto secs = sections_of(got->first);
    const V3Sec* ia = find_sec(secs, "installed_apps.list_inventory");
    REQUIRE(ia != nullptr);
    CHECK(ia->status == "disabled");
    CHECK(ia->adds.empty());
    // Everything else is collected beside it.
    REQUIRE(find_sec(secs, "msi_packages.list_inventory") != nullptr);
    CHECK(find_sec(secs, "msi_packages.list_inventory")->status == "full");
    CHECK(find_sec(secs, "windows_optional_features.list")->status == "full");
}

TEST_CASE("SAM-39: a plugin's switch covers every one of its facets, and an unknown name is ignored",
          "[sync][collector][collection_settings]") {
    fake_windows();
    Collector c(all_plugins(), must_complete_tuning());
    c.enabled->set({{"pkg_inventory", false}, {"a_future_collector", false}});
    const auto got = c.collect();
    REQUIRE(got.has_value());
    const auto secs = sections_of(got->first);
    for (const char* facet : {"pkg_inventory.managers", "pkg_inventory.packages",
                              "pkg_inventory.store_packages"}) {
        INFO(facet);
        REQUIRE(find_sec(secs, facet) != nullptr);
        CHECK(find_sec(secs, facet)->status == "disabled");
    }
    CHECK(g_fake[1].calls == 0);
    CHECK(find_sec(secs, "installed_apps.list_inventory")->status == "full");
}

TEST_CASE("SAM-39: an enabled collector whose plugin is not loaded still reports not_collected",
          "[sync][collector][collection_settings]") {
    fake_windows();
    SyncPluginMap m = all_plugins();
    m.erase("msi_packages");
    Collector c(m, must_complete_tuning());
    c.enabled->set({{"installed_apps", false}, {"msi_packages", true}});
    const auto got = c.collect();
    REQUIRE(got.has_value());
    const auto secs = sections_of(got->first);
    CHECK(find_sec(secs, "installed_apps.list_inventory")->status == "disabled");
    const V3Sec* msi = find_sec(secs, "msi_packages.list_inventory");
    REQUIRE(msi != nullptr);
    CHECK(msi->status == "not_collected");
    CHECK(msi->token == "not_loaded");
}

TEST_CASE("SAM-39: a switch takes effect inside the pass cooldown, both ways",
          "[sync][collector][collection_settings]") {
    fake_windows();
    Collector c(all_plugins(), must_complete_tuning());
    REQUIRE(c.collect().has_value()); // collected and cached
    c.ack();
    REQUIRE(g_fake[0].calls == 1);

    // Off, inside the cooldown: not served from the cache.
    c.enabled->set({{"installed_apps", false}});
    auto got = c.collect();
    REQUIRE(got.has_value());
    CHECK(find_sec(sections_of(got->first), "installed_apps.list_inventory")->status ==
          "disabled");
    CHECK(g_fake[0].calls == 1);
    c.ack();

    // On again, still inside the cooldown: the plugin is dispatched afresh and the rows come back
    // in full (the disabled section dropped the acknowledged set).
    c.enabled->set({});
    got = c.collect();
    REQUIRE(got.has_value());
    CHECK(g_fake[0].calls == 2);
    const auto secs = sections_of(got->first);
    REQUIRE(find_sec(secs, "installed_apps.list_inventory") != nullptr);
    CHECK(find_sec(secs, "installed_apps.list_inventory")->status == "full");
}

TEST_CASE("SAM-39: a disabled facet is sent once and then left out while it stays disabled",
          "[sync][collector][collection_settings]") {
    fake_windows();
    Collector c(all_plugins(), must_complete_tuning());
    c.enabled->set({{"installed_apps", false}});
    auto first = c.collect();
    REQUIRE(first.has_value());
    REQUIRE(find_sec(sections_of(first->first), "installed_apps.list_inventory") != nullptr);
    c.ack();
    const auto second = c.collect();
    REQUIRE(second.has_value());
    CHECK(find_sec(sections_of(second->first), "installed_apps.list_inventory") == nullptr);
}

// ============================================================================
// The component facet (`components`): ONE `sweep` dispatch with the kinds that are on,
// classified, planned against the acknowledged set and the token the server is known to hold, and
// behind the first-cycle hold. The fake plugin above answers from fixture rows and records what it
// was asked; no process, no sleep, no clock assertion.
// ============================================================================

namespace {

using yuzu::agent::SwComponent;

constexpr const char* kFacetComp = "components";

std::string comp_key(std::string_view suffix) {
    return "sync.installed_software.components." + std::string(suffix);
}
const std::string kUnknownTotalKey = "sync.installed_software.completeness_unknown_total";

// One fixture row: the `comp` line the plugin answers, and the record the section must carry for it.
struct CompFix {
    std::string kind;
    std::string name;
    std::string version{"1.0"};
    std::int64_t size{100};
    std::int64_t mtime{200};

    std::string path() const { return "/opt/acme/" + kind + "/" + name; }
    std::string line() const {
        return "comp|" + kind + "|" + name + "|" + version + "|manifest|" + path() + "|" +
               std::to_string(size) + "|" + std::to_string(mtime) + "|acme";
    }
    SwComponent row() const { return {kind, name, version, "manifest", path(), size, mtime, "acme"}; }
    // The canonical record, as it is on the wire after the `comp` tag (no record separator).
    std::string body() const {
        std::string rec = yuzu::agent::v3_component_record(*yuzu::agent::v3_component_wire_form(row()));
        rec.pop_back();
        return rec;
    }
    std::string hash() const {
        return yuzu::agent::v3_component_row_hash(*yuzu::agent::v3_component_wire_form(row()));
    }
};

const CompFix kJar{"java", "core.jar"};
const CompFix kJar2{"java", "extra.jar"};
const CompFix kPy{"python", "requests"};
const CompFix kNode{"node", "left-pad"};
const CompFix kLib{"native", "libz.so"};

void set_rows(const char* kind, const std::vector<CompFix>& rows) {
    auto& k = g_comp.by_kind[kind];
    k.rows.clear();
    for (const auto& r : rows)
        k.rows.push_back(r.line());
}

// Every kind walked in full, one row each (java two).
void standard_rows() {
    set_rows("java", {kJar, kJar2});
    set_rows("python", {kPy});
    set_rows("node", {kNode});
    set_rows("native", {kLib});
}

std::vector<std::string> sorted_bodies(std::vector<std::string> v) {
    std::sort(v.begin(), v.end());
    return v;
}
std::vector<std::string> bodies(const std::vector<CompFix>& rows) {
    std::vector<std::string> out;
    for (const auto& r : rows)
        out.push_back(r.body());
    return sorted_bodies(std::move(out));
}

SyncPluginMap component_plugins() { return with_component(every_plugin()); }

// The table's sections are acknowledged by one pass, then the cooldown passes: the hold is
// released and the next collect() dispatches.
void release_hold(Collector& c) {
    REQUIRE(c.collect_forced().has_value());
    c.ack();
    c.pass_cooldown();
}

struct CompRun {
    std::optional<V3Sec> comp;
    std::vector<V3Sec> secs;
    std::string hash;
};
// One collection (past the cooldown unless `fresh`), not acknowledged.
CompRun run_cycle(Collector& c, bool fresh = false) {
    if (!fresh)
        c.pass_cooldown();
    const auto got = c.collect();
    REQUIRE(got.has_value());
    CompRun r;
    r.secs = sections_of(got->first);
    r.hash = got->second;
    if (const V3Sec* s = find_sec(r.secs, kFacetComp))
        r.comp = *s;
    return r;
}

// A baseline: every kind walked in full, acknowledged; the harness is left with its KV.
CompRun baseline(Collector& c) {
    standard_rows();
    release_hold(c);
    CompRun r = run_cycle(c, /*fresh=*/true);
    REQUIRE(r.comp.has_value());
    c.ack();
    return r;
}

void check_empty_delta(const std::optional<V3Sec>& s, std::string_view token) {
    REQUIRE(s.has_value());
    CHECK(s->status == "delta");
    CHECK(s->comps.empty());
    CHECK(s->dels.empty());
    CHECK_FALSE(s->base.empty());
    CHECK(s->base == s->expect);
    CHECK(s->token == token);
}

} // namespace

TEST_CASE("component facet: one sweep dispatch per collection, with the kinds that are on",
          "[sync][collector][component]") {
    fake_all_supported();
    SECTION("all four kinds on") {
        Collector c(component_plugins(), must_complete_tuning());
        release_hold(c);
        CHECK(g_comp.calls == 0); // the hold: nothing was dispatched
        run_cycle(c, true);
        CHECK(g_comp.calls == 1);
        CHECK(g_comp.actions == std::vector<std::string>{"sweep"});
        CHECK(g_comp.kinds == std::vector<std::string>{"java,python,node,native"});
    }
    SECTION("native switched off") {
        Collector c(component_plugins(), must_complete_tuning());
        c.enabled->set({{"components_native", false}});
        release_hold(c);
        run_cycle(c, true);
        CHECK(g_comp.calls == 1);
        CHECK(g_comp.actions == std::vector<std::string>{"sweep"});
        CHECK(g_comp.kinds == std::vector<std::string>{"java,python,node"});
    }
}

TEST_CASE("component facet: the first cycle after the hold is one full section; the next sends nothing",
          "[sync][collector][component]") {
    fake_all_supported();
    Collector c(component_plugins(), must_complete_tuning());
    standard_rows();
    release_hold(c);
    const auto first = run_cycle(c, true);
    REQUIRE(first.comp.has_value());
    CHECK(first.comp->status == "full");
    CHECK(first.comp->token.empty());
    CHECK(sorted_bodies(first.comp->comps) == bodies({kJar, kJar2, kPy, kNode, kLib}));
    CHECK(c.src.wants_blob());
    c.ack();

    const auto second = run_cycle(c);
    CHECK_FALSE(second.comp.has_value());
    CHECK(second.secs.empty());
    CHECK(second.hash == first.hash);
    CHECK_FALSE(c.src.wants_blob());
}

TEST_CASE("component facet: a removed row is one `-`, a changed version one `-` and one comp",
          "[sync][collector][component]") {
    fake_all_supported();
    Collector c(component_plugins(), must_complete_tuning());
    baseline(c);

    set_rows("python", {});
    const auto removed = run_cycle(c);
    REQUIRE(removed.comp.has_value());
    CHECK(removed.comp->status == "delta");
    CHECK(removed.comp->comps.empty());
    CHECK(removed.comp->dels == std::vector<std::string>{kPy.hash()});
    c.ack();

    CompFix newer = kJar;
    newer.version = "2.0";
    set_rows("java", {newer, kJar2});
    const auto changed = run_cycle(c);
    REQUIRE(changed.comp.has_value());
    CHECK(changed.comp->status == "delta");
    CHECK(changed.comp->comps == std::vector<std::string>{newer.body()});
    CHECK(changed.comp->dels == std::vector<std::string>{kJar.hash()});
}

TEST_CASE("component facet: a kind the walk did not finish sends what it reached, marked part, and "
          "the rows it no longer reaches are deleted",
          "[sync][collector][component]") {
    fake_all_supported();
    using yuzu::shared::StatusLevel;
    constexpr const char* kCause = "linux:components:section_rows";
    SECTION("a constrained kind with fewer rows than were acknowledged") {
        Collector c(component_plugins(), must_complete_tuning());
        baseline(c);
        g_comp.by_kind["java"].level = StatusLevel::constrained;
        g_comp.by_kind["java"].tokens = kCause;
        set_rows("java", {kJar});
        const auto run = run_cycle(c);
        REQUIRE(run.comp.has_value());
        CHECK(run.comp->status == "delta");
        CHECK(run.comp->token == "java=part");
        CHECK(run.comp->comps.empty());
        CHECK(run.comp->dels == std::vector<std::string>{kJar2.hash()});
    }
    SECTION("a constrained kind with NO rows is part too; the other kinds' rows are sent") {
        Collector c(component_plugins(), must_complete_tuning());
        standard_rows();
        g_comp.by_kind["java"].level = StatusLevel::constrained;
        g_comp.by_kind["java"].tokens = kCause;
        set_rows("java", {});
        release_hold(c);
        const auto first = run_cycle(c, true);
        REQUIRE(first.comp.has_value());
        CHECK(first.comp->status == "full");
        CHECK(first.comp->token == "java=part");
        CHECK(sorted_bodies(first.comp->comps) == bodies({kPy, kNode, kLib}));
        c.ack();
        // ...and a kind that reaches nothing deletes what the server holds of it.
        set_rows("java", {kJar, kJar2});
        g_comp.by_kind["java"].level = StatusLevel::supported;
        g_comp.by_kind["java"].tokens.clear();
        REQUIRE(run_cycle(c).comp.has_value());
        c.ack();
        g_comp.by_kind["java"].level = StatusLevel::constrained;
        set_rows("java", {});
        const auto gone = run_cycle(c);
        REQUIRE(gone.comp.has_value());
        CHECK(gone.comp->token == "java=part");
        CHECK(gone.comp->dels.size() == 2);
        CHECK(gone.comp->comps.empty());
    }
}

TEST_CASE("component facet: a kind stopped by the device, the memory or the row-text bound is part like any other",
          "[sync][collector][component]") {
    fake_all_supported();
    for (const char* cause : {"other_device", "memory_cap", "budget_row_bytes"}) {
        INFO(cause);
        Collector c(component_plugins(), must_complete_tuning());
        baseline(c);
        g_comp.by_kind["java"].level = yuzu::shared::StatusLevel::constrained;
        g_comp.by_kind["java"].tokens = std::string("linux:components:") + cause;
        set_rows("java", {kJar});
        const auto run = run_cycle(c);
        REQUIRE(run.comp.has_value());
        CHECK(run.comp->token == "java=part");
        CHECK(run.comp->dels == std::vector<std::string>{kJar2.hash()}); // the rows it kept stay
    }
}

TEST_CASE("component facet: the shared budget adds lim=1; the token alone moves a section",
          "[sync][collector][component]") {
    fake_all_supported();
    for (const char* cause : {"budget_time", "budget_entries"}) {
        INFO(cause);
        Collector c(component_plugins(), must_complete_tuning());
        baseline(c);
        // The cause is on the sweep row and on a kind that still had work.
        g_comp.sweep_tokens = std::string("linux:components:") + cause;
        g_comp.by_kind["native"].level = yuzu::shared::StatusLevel::constrained;
        g_comp.by_kind["native"].tokens = g_comp.sweep_tokens;
        check_empty_delta(run_cycle(c).comp, "native=part,lim=1"); // after the kind markers
        c.ack();
        CHECK_FALSE(run_cycle(c).comp.has_value()); // unchanged rows, unchanged token
        g_comp.sweep_tokens.clear();
        g_comp.by_kind["native"].level = yuzu::shared::StatusLevel::supported;
        g_comp.by_kind["native"].tokens.clear();
        check_empty_delta(run_cycle(c).comp, ""); // the budget holds again: no marker
    }
}

TEST_CASE("component facet: an unreadable mount table is status-only and touches nothing",
          "[sync][collector][component]") {
    fake_all_supported();
    Collector c(component_plugins(), must_complete_tuning());
    baseline(c);
    const std::string acked_before = c.kv[comp_key("acked")];
    REQUIRE_FALSE(acked_before.empty());
    const std::string cause = "linux:components:mount_table_unreadable";
    g_comp.sweep_tokens = cause;
    for (const char* k : {"java", "python", "node", "native"}) {
        g_comp.by_kind[k].level = yuzu::shared::StatusLevel::constrained;
        g_comp.by_kind[k].tokens = cause;
    }
    const auto run = run_cycle(c);
    REQUIRE(run.comp.has_value());
    CHECK(run.comp->status == "constrained");
    CHECK(run.comp->token == "mount_table_unreadable");
    CHECK(run.comp->comps.empty());
    CHECK(c.kv[comp_key("acked")] == acked_before); // not modified at collection time
}

namespace {

// A source over installed_apps and the component plugin only, so a runner sees one call for each
// per pass, apps first.
SyncPluginMap apps_and_component() {
    return {{"installed_apps", &kFakeIa}, {"components", &kFakeComponentDesc}};
}
// A runner that ends every second call (the component's) with `outcome`, without running it.
yuzu::agent::CollectorTuning component_call_ends(yuzu::shared::BoundedCallStatus outcome) {
    yuzu::agent::CollectorTuning t;
    auto n = std::make_shared<int>(0);
    t.runner = [outcome, n](std::chrono::milliseconds,
                            std::function<yuzu::agent::LocalDispatcher::Result()> fn)
        -> yuzu::agent::CollectorCallResult {
        if (++*n % 2 == 0)
            return {std::nullopt, outcome};
        return {fn(), yuzu::shared::BoundedCallStatus::Completed};
    };
    return t;
}

std::string sweep_text(std::initializer_list<std::string> lines) {
    return nl(lines);
}
const std::string kOkRow = "status|sweep|supported|-";
const std::string kScanOk = "status|java|supported|-";
const std::string kPyOk = "status|python|supported|-";
const std::string kNodeOk = "status|node|supported|-";
const std::string kNativeOk = "status|native|supported|-";

} // namespace

TEST_CASE("component facet: every answer that is not a usable read is status-only and deletes nothing",
          "[sync][collector][component]") {
    fake_all_supported();
    using yuzu::shared::BoundedCallStatus;
    struct Case {
        const char* name;
        std::function<void()> fixture;
        const char* status;
        const char* token;
        std::optional<BoundedCallStatus> ended;
        bool busy{false};
        bool native_off{false};
    };
    const std::vector<Case> cases = {
        {"timeout", [] {}, "timeout", "timeout", BoundedCallStatus::TimedOut},
        {"rejected", [] {}, "timeout", "rejected", BoundedCallStatus::Rejected},
        {"busy", [] {}, "timeout", "busy", std::nullopt, true},
        {"rc 1", [] { g_comp.rc = 1; }, "constrained", "rc=1", std::nullopt},
        {"truncated", [] { g_comp.raw = std::string(yuzu::agent::kInventoryCaptureCap + 64, 'x'); },
         "constrained", "truncated", std::nullopt},
        {"no sweep row",
         [] { g_comp.raw = sweep_text({kScanOk, kPyOk, kNodeOk, kNativeOk}) + kCoverageWhole + "\n"; }, "constrained",
         "malformed", std::nullopt},
        {"two sweep rows",
         [] { g_comp.raw = sweep_text({kOkRow, kOkRow, kScanOk, kPyOk, kNodeOk, kNativeOk}) + kCoverageWhole + "\n"; },
         "constrained", "malformed", std::nullopt},
        {"a missing kind row",
         [] { g_comp.raw = sweep_text({kOkRow, kScanOk, kPyOk, kNodeOk}) + kCoverageWhole + "\n"; }, "constrained",
         "malformed", std::nullopt},
        {"a row for a kind that was not requested",
         [] { g_comp.raw = sweep_text({kOkRow, kScanOk, kPyOk, kNodeOk, kNativeOk}) + kCoverageWhole + "\n"; }, "constrained",
         "malformed", std::nullopt, false, true},
        {"an unknown level",
         [] { g_comp.raw = sweep_text({kOkRow, "status|java|weird|-", kPyOk, kNodeOk, kNativeOk}) + kCoverageWhole + "\n"; },
         "constrained", "malformed", std::nullopt},
    };
    for (const auto& k : cases) {
        INFO(k.name);
        Collector base(apps_and_component(), must_complete_tuning());
        baseline(base);
        const std::string acked_before = base.kv[comp_key("acked")];

        g_comp.reset();
        standard_rows();
        k.fixture();
        Collector c(apps_and_component(),
                    k.ended ? component_call_ends(*k.ended) : must_complete_tuning());
        c.kv = base.kv;
        if (k.native_off)
            c.enabled->set({{"components_native", false}});
        if (k.busy)
            REQUIRE(c.workers->try_begin("components"));
        g_fake[0].out["list_inventory"] = "inv|alpha|1.0|Acme\ninv|beta|2.1|Acme\ninv|gamma|3.0|Acme\n";
        const auto run = run_cycle(c, true);
        REQUIRE(run.comp.has_value());
        CHECK(run.comp->status == k.status);
        CHECK(run.comp->token == k.token);
        CHECK(run.comp->comps.empty());
        CHECK(run.comp->dels.empty());
        CHECK(c.kv[comp_key("acked")] == acked_before);
        // The other facets of the same blob are unaffected.
        const V3Sec* apps = find_sec(run.secs, kFacetApps);
        REQUIRE(apps != nullptr);
        CHECK(apps->status == "delta");
        CHECK(apps->adds.size() == 1);
        if (k.busy)
            c.workers->end("components");
        fake_all_supported();
    }
}

TEST_CASE("component facet: a sweep that ended without an answer is never cached",
          "[sync][collector][component]") {
    fake_all_supported();
    using yuzu::shared::BoundedCallStatus;
    Collector base(apps_and_component(), must_complete_tuning());
    baseline(base);
    for (const auto outcome : {BoundedCallStatus::TimedOut, BoundedCallStatus::Rejected}) {
        g_comp.reset();
        standard_rows();
        Collector c(apps_and_component(), component_call_ends(outcome));
        c.kv = base.kv;
        const auto first = run_cycle(c, true);
        REQUIRE(first.comp.has_value());
        CHECK(first.comp->status == "timeout");
        CHECK(first.comp->token ==
              (outcome == BoundedCallStatus::TimedOut ? "timeout" : "rejected"));
        CHECK(g_comp.calls == 0); // the runner ended the call without running it
        c.ack();
        // Inside the cooldown the table facets answer from their cache; the component's answer was
        // not cached, so its dispatch is the runner's next call, and it completes.
        const auto second = run_cycle(c, true);
        CHECK(g_comp.calls == 1);
        REQUIRE(second.comp.has_value());
        CHECK(second.comp->status == "full");
    }
}

TEST_CASE("component facet: a status-only acknowledgement clears the acked set and the token, "
          "and the next usable cycle is full, restart or not",
          "[sync][collector][component]") {
    fake_all_supported();
    for (const bool restart : {false, true}) {
        INFO("restart " << restart);
        Collector c(component_plugins(), must_complete_tuning());
        baseline(c);
        REQUIRE_FALSE(c.kv[comp_key("acked")].empty());
        REQUIRE(c.kv[comp_key("token")] == "k:");
        g_comp.rc = 1;
        const auto bad = run_cycle(c);
        REQUIRE(bad.comp.has_value());
        CHECK(bad.comp->status == "constrained");
        c.ack();
        CHECK(c.kv[comp_key("acked")].empty());
        CHECK(c.kv[comp_key("token")].empty());

        g_comp.rc = 0;
        std::optional<V3Sec> next;
        if (restart) {
            Collector again(component_plugins(), must_complete_tuning());
            again.kv = c.kv;
            next = run_cycle(again, true).comp;
        } else {
            next = run_cycle(c).comp;
        }
        REQUIRE(next.has_value());
        CHECK(next->status == "full"); // never a delta over a facet whose stored status is not full
        CHECK(next->base.empty());
        CHECK(next->comps.size() == 5);
    }
}

TEST_CASE("component facet: a Windows-shaped answer sets the unsupported kinds aside",
          "[sync][collector][component]") {
    fake_all_supported();
    using yuzu::shared::StatusLevel;
    Collector c(component_plugins(), must_complete_tuning());
    standard_rows();
    for (const char* k : {"python", "node"}) {
        g_comp.by_kind[k].level = StatusLevel::unsupported;
        g_comp.by_kind[k].tokens = "windows:planned";
        set_rows(k, {});
    }
    release_hold(c);
    const auto first = run_cycle(c, true);
    REQUIRE(first.comp.has_value());
    CHECK(first.comp->status == "full"); // never an empty full
    CHECK(first.comp->token == "python=na,node=na");
    CHECK(sorted_bodies(first.comp->comps) == bodies({kJar, kJar2, kLib}));
    CHECK(c.kv.count(kUnknownTotalKey) == 0);
    c.ack();

    // native constrained, typed CONSTRAINED and PARTIAL.
    g_comp.by_kind["native"].level = StatusLevel::constrained;
    g_comp.by_kind["native"].tokens = "linux:components:section_rows";
    const auto part = run_cycle(c);
    REQUIRE(part.comp.has_value());
    CHECK(part.comp->token == "python=na,node=na,native=part");
    CHECK(c.kv.count(kUnknownTotalKey) == 0);
}

TEST_CASE("component facet: every requested kind unsupported is not_collected and moves no counter",
          "[sync][collector][component]") {
    fake_all_supported();
    Collector c(component_plugins(), must_complete_tuning());
    for (const char* k : {"java", "python", "node", "native"}) {
        g_comp.by_kind[k].level = yuzu::shared::StatusLevel::unsupported;
        g_comp.by_kind[k].tokens = "macos:planned";
    }
    release_hold(c);
    const auto run = run_cycle(c, true); // typed UNAVAILABLE and UNKNOWN
    REQUIRE(run.comp.has_value());
    CHECK(run.comp->status == "not_collected");
    CHECK(run.comp->token == "unsupported");
    CHECK(run.comp->comps.empty());
    CHECK(c.kv.count(kUnknownTotalKey) == 0);
}

TEST_CASE("component facet: a typed result that declares nothing is unknown and counted; one that "
          "contradicts the status rows is malformed",
          "[sync][collector][component]") {
    fake_all_supported();
    SECTION("completeness UNKNOWN") {
        Collector c(component_plugins(), must_complete_tuning());
        standard_rows();
        g_comp.declared = false;
        release_hold(c);
        const auto run = run_cycle(c, true);
        REQUIRE(run.comp.has_value());
        CHECK(run.comp->status == "constrained");
        CHECK(run.comp->token == "unknown");
        CHECK(run.comp->comps.empty());
        CHECK(c.kv[kUnknownTotalKey] == "1");
    }
    SECTION("OK and FULL beside a constrained kind") {
        Collector c(component_plugins(), must_complete_tuning());
        standard_rows();
        g_comp.by_kind["java"].level = yuzu::shared::StatusLevel::constrained;
        g_comp.typed = {YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL, ""};
        release_hold(c);
        const auto run = run_cycle(c, true);
        REQUIRE(run.comp.has_value());
        CHECK(run.comp->status == "constrained");
        CHECK(run.comp->token == "malformed");
        CHECK(c.kv.count(kUnknownTotalKey) == 0);
    }
    SECTION("CONSTRAINED and PARTIAL with no constrained row") {
        Collector c(component_plugins(), must_complete_tuning());
        standard_rows();
        g_comp.typed = {YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL, "x"};
        release_hold(c);
        const auto run = run_cycle(c, true);
        REQUIRE(run.comp.has_value());
        CHECK(run.comp->status == "constrained");
        CHECK(run.comp->token == "malformed");
    }
}

TEST_CASE("component facet: a comp row that is not nine tokens of a requested kind with a name is "
          "dropped and makes its kind partial",
          "[sync][collector][component]") {
    fake_all_supported();
    struct Case {
        const char* name;
        std::string bad;
        const char* token;
    };
    const std::vector<Case> cases = {
        {"eight tokens", "comp|java|x|1.0|manifest|/opt/acme/java/x|100|200", "java=part"},
        {"ten tokens", "comp|java|x|1.0|manifest|/opt/acme/java/x|100|200|acme|extra", "java=part"},
        {"an empty name", "comp|java||1.0|manifest|/opt/acme/java/x|100|200|acme", "java=part"},
        {"a name the field clamp empties",
         "comp|java|\x1f|1.0|manifest|/opt/acme/java/x|100|200|acme", "java=part"},
        {"neither a comp row nor a status row",
         "Comp|java|x|1.0|manifest|/opt/acme/java/x|100|200|acme",
         "java=part,python=part,node=part,native=part"},
        {"a kind that was not requested", kLib.line(), "java=part,python=part,node=part,native=off"},
    };
    for (const auto& k : cases) {
        INFO(k.name);
        Collector c(component_plugins(), must_complete_tuning());
        g_comp.reset();
        set_rows("java", {kJar});
        g_comp.stray = {k.bad};
        if (std::string_view{k.name}.starts_with("a kind"))
            c.enabled->set({{"components_native", false}});
        release_hold(c);
        const auto run = run_cycle(c, true);
        REQUIRE(run.comp.has_value());
        CHECK(run.comp->status == "full");
        CHECK(run.comp->token == k.token);
        CHECK(run.comp->comps == std::vector<std::string>{kJar.body()}); // never read as nine
        fake_all_supported();
    }
}

TEST_CASE("component facet: the plugin-wide switch, the kind switches and the cache",
          "[sync][collector][component]") {
    fake_all_supported();
    SECTION("components off: disabled, nothing dispatched") {
        Collector c(component_plugins(), must_complete_tuning());
        standard_rows();
        c.enabled->set({{"components", false}});
        const auto run = run_cycle(c, true); // before the hold: the switch is read first
        REQUIRE(run.comp.has_value());
        CHECK(run.comp->status == "disabled");
        CHECK(run.comp->token == "switched_off");
        c.ack();
        CHECK_FALSE(run_cycle(c).comp.has_value()); // a disabled section is sent once
        CHECK(g_comp.calls == 0);
    }
    SECTION("native off: the token says so and the acknowledged native rows are deleted") {
        Collector c(component_plugins(), must_complete_tuning());
        baseline(c);
        c.enabled->set({{"components_native", false}});
        const auto run = run_cycle(c);
        REQUIRE(run.comp.has_value());
        CHECK(run.comp->status == "delta");
        CHECK(run.comp->token == "native=off");
        CHECK(run.comp->dels == std::vector<std::string>{kLib.hash()});
        CHECK(run.comp->comps.empty());
        c.ack();
        // Switching it back on, inside the cooldown, drops the cached answer.
        const int before = g_comp.calls;
        c.enabled->set({});
        const auto back = run_cycle(c, true);
        CHECK(g_comp.calls == before + 1);
        CHECK(g_comp.kinds.back() == "java,python,node,native");
        REQUIRE(back.comp.has_value());
        CHECK(back.comp->comps == std::vector<std::string>{kLib.body()});
    }
    SECTION("all four kinds off is disabled") {
        Collector c(component_plugins(), must_complete_tuning());
        c.enabled->set({{"components_java", false},
                        {"components_python", false},
                        {"components_node", false},
                        {"components_native", false}});
        const auto run = run_cycle(c, true);
        REQUIRE(run.comp.has_value());
        CHECK(run.comp->status == "disabled");
        CHECK(run.comp->token == "switched_off");
        c.ack();
        CHECK_FALSE(run_cycle(c).comp.has_value());
        CHECK(g_comp.calls == 0);
    }
}

TEST_CASE("component facet: no plugin is not_collected:not_loaded", "[sync][collector][component]") {
    fake_all_supported();
    Collector c(every_plugin(), must_complete_tuning());
    release_hold(c);
    const auto run = run_cycle(c, true);
    REQUIRE(run.comp.has_value());
    CHECK(run.comp->status == "not_collected");
    CHECK(run.comp->token == "not_loaded");
}

TEST_CASE("component facet: a nack, a whole-source nack and a forced send each make the next section full",
          "[sync][collector][component]") {
    fake_all_supported();
    const auto next_after = [](const std::vector<std::string>& nack, bool forced) {
        Collector c(component_plugins(), must_complete_tuning());
        baseline(c);
        set_rows("python", {});
        REQUIRE(run_cycle(c).comp->status == "delta");
        if (!forced) {
            c.ack(nack);
            CHECK(c.kv[comp_key("need_full")] == "1");
        }
        c.pass_cooldown();
        if (forced)
            c.src.on_force_full();
        const auto got = c.collect();
        REQUIRE(got.has_value());
        const auto secs = sections_of(got->first);
        const V3Sec* s = find_sec(secs, kFacetComp);
        REQUIRE(s != nullptr);
        return s->status;
    };
    CHECK(next_after({"installed_software:components"}, false) == "full");
    CHECK(next_after({"installed_software"}, false) == "full");
    CHECK(next_after({}, true) == "full");
}

TEST_CASE("component facet: a section cut at the row cap, once acknowledged, sends nothing next time",
          "[sync][collector][component]") {
    fake_all_supported();
    Collector c(component_plugins(), must_complete_tuning());
    release_hold(c);
    auto& rows = g_comp.by_kind["java"].rows;
    for (std::size_t i = 0; i <= yuzu::agent::kV3MaxComponents; ++i)
        rows.push_back(CompFix{"java", "n" + std::to_string(i)}.line());
    const auto first = run_cycle(c, true);
    REQUIRE(first.comp.has_value());
    CHECK(first.comp->status == "full");
    CHECK(first.comp->token == "cut=rows");
    CHECK(first.comp->comps.size() == yuzu::agent::kV3MaxComponents);
    c.ack();
    CHECK_FALSE(run_cycle(c).comp.has_value());
}

TEST_CASE("component facet: rows over the cap in an earlier kind leave the later status rows read",
          "[sync][collector][component]") {
    fake_all_supported();
    Collector c(component_plugins(), must_complete_tuning());
    release_hold(c);
    // Each kind's status row follows the rows of the kind before it, and java alone is past the
    // cap: the read goes on, so every status row is found and the planner cuts the section. The
    // native row stands past what the parser keeps, so native is partial.
    std::string out = sweep_text({kOkRow, kScanOk});
    for (std::size_t i = 0; i <= yuzu::agent::kV3MaxComponents; ++i)
        out += CompFix{"java", "n" + std::to_string(i)}.line() + "\n";
    out += sweep_text({kPyOk, kNodeOk});
    out += kLib.line() + "\n";
    out += kNativeOk + "\n" + kCoverageWhole + "\n";
    g_comp.raw = out;
    const auto run = run_cycle(c, true);
    REQUIRE(run.comp.has_value());
    CHECK(run.comp->status == "full");
    CHECK(run.comp->token == "native=part,cut=rows");
    CHECK(run.comp->comps.size() == yuzu::agent::kV3MaxComponents);
}

TEST_CASE("component facet: a row past the parser cap marks its kind partial when duplicates keep "
          "the section under the cap",
          "[sync][collector][component]") {
    fake_all_supported();
    Collector c(component_plugins(), must_complete_tuning());
    release_hold(c);
    auto& rows = g_comp.by_kind["java"].rows;
    rows.assign(yuzu::agent::kV3MaxComponents + 1, kJar.line());
    rows.push_back(kJar2.line()); // distinct, and past what the parser keeps
    const auto run = run_cycle(c, true);
    REQUIRE(run.comp.has_value());
    CHECK(run.comp->status == "full");
    CHECK(run.comp->token == "java=part"); // and no cut=: one row is left after the duplicates go
    CHECK(run.comp->comps == std::vector<std::string>{kJar.body()});
}

TEST_CASE("component facet: a restart reloads acked, need_full and the known token", "[sync][collector][component]") {
    fake_all_supported();
    Collector c(component_plugins(), must_complete_tuning());
    baseline(c);
    g_comp.by_kind["java"].level = yuzu::shared::StatusLevel::constrained;
    REQUIRE(run_cycle(c).comp.has_value()); // java=part: a token change
    c.ack();
    CHECK(c.kv[comp_key("token")] == "k:java=part");

    Collector again(component_plugins(), must_complete_tuning());
    again.kv = c.kv;
    CHECK_FALSE(run_cycle(again, true).comp.has_value()); // an unchanged host sends nothing

    Collector need(component_plugins(), must_complete_tuning());
    need.kv = c.kv;
    need.kv[comp_key("need_full")] = "1";
    const auto full = run_cycle(need, true);
    REQUIRE(full.comp.has_value());
    CHECK(full.comp->status == "full");
}

TEST_CASE("component facet: an acknowledgement lost over a token-only change is repaired by an empty delta",
          "[sync][collector][component]") {
    fake_all_supported();
    using yuzu::shared::StatusLevel;
    for (const bool restart : {false, true}) {
        INFO("restart " << restart);
        Collector c(component_plugins(), must_complete_tuning());
        standard_rows();
        g_comp.by_kind["java"].level = StatusLevel::constrained; // A: java=part
        release_hold(c);
        const auto a = run_cycle(c, true);
        REQUIRE(a.comp.has_value());
        CHECK(a.comp->token == "java=part");
        c.ack();

        g_comp.by_kind["java"].level = StatusLevel::supported; // B: complete, the same rows
        const auto b = run_cycle(c);
        check_empty_delta(b.comp, "");
        // ...and its acknowledgement is lost: no ack. The stored token is erased, not left at A.
        CHECK(c.kv[comp_key("token")].empty());

        std::unique_ptr<Collector> restarted;
        Collector* live = &c;
        if (restart) {
            restarted = std::make_unique<Collector>(component_plugins(), must_complete_tuning());
            restarted->kv = c.kv;
            live = restarted.get();
        }
        g_comp.by_kind["java"].level = StatusLevel::constrained; // A again
        const auto again = run_cycle(*live, restart);
        check_empty_delta(again.comp, "java=part"); // never nothing
        live->ack();
        CHECK(live->kv[comp_key("token")] == "k:java=part");
        CHECK_FALSE(run_cycle(*live).comp.has_value()); // once acknowledged, an identical cycle is quiet
    }
}

TEST_CASE("component facet: the token key is written on acknowledgement, erased once per change, "
          "and an unmarked value costs one empty delta",
          "[sync][collector][component]") {
    fake_all_supported();
    Collector c(component_plugins(), must_complete_tuning());
    baseline(c);
    CHECK(c.kv[comp_key("token")] == "k:");
    CHECK(c.writes[comp_key("token")] == 1);

    // No write on an unchanged acknowledged cycle.
    REQUIRE_FALSE(run_cycle(c).comp.has_value());
    c.ack();
    CHECK(c.writes[comp_key("token")] == 1);

    // A section with a different token is put in the blob: erased once, rewritten on the ack.
    g_comp.by_kind["java"].level = yuzu::shared::StatusLevel::constrained;
    REQUIRE(run_cycle(c).comp.has_value());
    CHECK(c.writes[comp_key("token")] == 2);
    CHECK(c.kv[comp_key("token")].empty());
    REQUIRE(c.collect().has_value()); // collected again, still unacknowledged: nothing more to erase
    CHECK(c.writes[comp_key("token")] == 2);
    c.ack();
    CHECK(c.writes[comp_key("token")] == 3);
    CHECK(c.kv[comp_key("token")] == "k:java=part");

    // Stored values that are not a known token: absent, empty and unmarked each cost one empty delta.
    g_comp.by_kind["java"].level = yuzu::shared::StatusLevel::supported;
    Collector good(component_plugins(), must_complete_tuning());
    baseline(good);
    for (const std::optional<std::string>& stored :
         {std::optional<std::string>{}, std::optional<std::string>{""},
          std::optional<std::string>{"java=part"}}) {
        const std::string label = stored.value_or("absent");
        INFO(label);
        Collector r(component_plugins(), must_complete_tuning());
        r.kv = good.kv;
        if (stored)
            r.kv[comp_key("token")] = *stored;
        else
            r.kv.erase(comp_key("token"));
        check_empty_delta(run_cycle(r, true).comp, "");
        r.ack();
        CHECK(r.kv[comp_key("token")] == "k:");
        CHECK_FALSE(run_cycle(r).comp.has_value());
    }
}

TEST_CASE("component facet: the first-cycle hold, a new device", "[sync][collector][component]") {
    fake_all_supported();
    Collector c(component_plugins(), must_complete_tuning());
    standard_rows();
    const auto first = run_cycle(c, true);
    CHECK(g_comp.calls == 0);
    REQUIRE(first.comp.has_value());
    CHECK(first.comp->status == "not_collected");
    CHECK(first.comp->token == "awaiting_settings");
    CHECK(first.comp->comps.empty());
    c.ack();
    // A second pass INSIDE the cooldown stays held: the cached answer, already acknowledged.
    const auto inside = run_cycle(c, true);
    CHECK(g_comp.calls == 0);
    CHECK_FALSE(inside.comp.has_value());
    // Past it, the hold is released and the components arrive.
    const auto after = run_cycle(c);
    CHECK(g_comp.calls == 1);
    REQUIRE(after.comp.has_value());
    CHECK(after.comp->status == "full");
}

TEST_CASE("component facet: the hold is released with native switched off, and no native row ever leaves",
          "[sync][collector][component]") {
    fake_all_supported();
    Collector c(component_plugins(), must_complete_tuning());
    standard_rows();
    std::vector<CompRun> blobs;
    blobs.push_back(run_cycle(c, true));
    c.ack();
    c.enabled->set({{"components_native", false}}); // the settings arrive
    c.pass_cooldown();
    blobs.push_back(run_cycle(c, true));
    CHECK(g_comp.calls == 1);
    CHECK(g_comp.kinds == std::vector<std::string>{"java,python,node"});
    REQUIRE(blobs.back().comp.has_value());
    CHECK(blobs.back().comp->status == "full");
    CHECK(blobs.back().comp->token == "native=off");
    for (const auto& b : blobs)
        if (b.comp)
            for (const auto& body : b.comp->comps)
                CHECK_FALSE(body.starts_with("native"));
}

TEST_CASE("component facet: settings that arrive inside the cooldown release the hold at once",
          "[sync][collector][component]") {
    fake_all_supported();
    Collector c(component_plugins(), must_complete_tuning());
    standard_rows();
    REQUIRE(run_cycle(c, true).comp.has_value()); // held, cached
    c.ack();
    c.enabled->set({{"components_native", false}}); // the set of enabled kinds changes
    const auto run = run_cycle(c, true);
    CHECK(g_comp.calls == 1);
    REQUIRE(run.comp.has_value());
    CHECK(run.comp->token == "native=off");
}

TEST_CASE("component facet: an agent that already holds acknowledged state is not held",
          "[sync][collector][component]") {
    fake_all_supported();
    SECTION("an acknowledged set on one table facet") {
        Collector table(every_plugin(), must_complete_tuning());
        REQUIRE(table.collect_forced().has_value());
        table.ack();
        Collector c(component_plugins(), must_complete_tuning());
        for (const auto& [k, v] : table.kv)
            c.kv[k] = k == acked_key(kFacetApps) ? v : (k.ends_with(".acked") ? std::string{} : v);
        REQUIRE_FALSE(c.kv[acked_key(kFacetApps)].empty());
        run_cycle(c, true);
        CHECK(g_comp.calls == 1);
        CHECK(g_comp.actions == std::vector<std::string>{"sweep"});
    }
    SECTION("only the component facet's own acknowledged set") {
        Collector full(component_plugins(), must_complete_tuning());
        baseline(full);
        Collector c(component_plugins(), must_complete_tuning());
        c.kv = full.kv;
        for (auto& [k, v] : c.kv)
            if (k.ends_with(".acked") && k != comp_key("acked"))
                v.clear();
        REQUIRE_FALSE(c.kv[comp_key("acked")].empty());
        const int before = g_comp.calls;
        run_cycle(c, true);
        CHECK(g_comp.calls == before + 1);
    }
}

TEST_CASE("component facet: an acknowledged status-only section releases the hold too",
          "[sync][collector][component]") {
    fake_all_supported();
    // Only the component plugin is loaded: the eleven table facets are status-only (`not_loaded`),
    // so no acked set exists anywhere; the acknowledgement of those sections is the release.
    Collector c({{"components", &kFakeComponentDesc}}, must_complete_tuning());
    standard_rows();
    const auto first = run_cycle(c, true);
    CHECK(g_comp.calls == 0);
    REQUIRE(first.comp.has_value());
    CHECK(first.comp->token == "awaiting_settings");
    c.ack();
    const auto next = run_cycle(c);
    CHECK(g_comp.calls == 1);
    REQUIRE(next.comp.has_value());
    CHECK(next.comp->status == "full");
    // Sync now after that acknowledgement does not hold it again: a forced send clears the
    // status bookkeeping, not the fact that the server has answered.
    Collector sync_now({{"components", &kFakeComponentDesc}}, must_complete_tuning());
    REQUIRE(run_cycle(sync_now, true).comp.has_value());
    sync_now.ack();
    sync_now.pass_cooldown();
    const int calls_before = g_comp.calls;
    const auto forced = sync_now.collect_forced();
    REQUIRE(forced.has_value());
    CHECK(g_comp.calls == calls_before + 1);
    const auto forced_secs = sections_of(forced->first); // named: `forced_comp` points into it
    const V3Sec* forced_comp = find_sec(forced_secs, kFacetComp);
    REQUIRE(forced_comp != nullptr);
    CHECK(forced_comp->status == "full");
    // A nacked first report releases nothing.
    Collector nacked({{"components", &kFakeComponentDesc}}, must_complete_tuning());
    REQUIRE(run_cycle(nacked, true).comp.has_value());
    nacked.ack({"installed_software"});
    const int before = g_comp.calls;
    const auto held = run_cycle(nacked);
    CHECK(g_comp.calls == before);
    REQUIRE(held.comp.has_value());
    CHECK(held.comp->token == "awaiting_settings");
}

TEST_CASE("component facet: a nack after the release leaves the hold released",
          "[sync][collector][component]") {
    fake_all_supported();
    // Only the component plugin is loaded: no table facet holds an acked set, so the release rests
    // on the acknowledgement this process has seen.
    Collector c({{"components", &kFakeComponentDesc}}, must_complete_tuning());
    standard_rows();
    REQUIRE(run_cycle(c, true).comp.has_value()); // held
    c.ack();
    const auto released = run_cycle(c);
    CHECK(g_comp.calls == 1);
    REQUIRE(released.comp.has_value());
    CHECK(released.comp->status == "full");
    // The whole source is nacked: nothing of it is committed, and the hold does not come back.
    c.ack({"installed_software"});
    const auto again = run_cycle(c);
    CHECK(g_comp.calls == 2);
    REQUIRE(again.comp.has_value());
    CHECK(again.comp->status == "full");
}

TEST_CASE("component facet: a restart whose only acknowledgements were status-only is held "
          "one cycle",
          "[sync][collector][component]") {
    fake_all_supported();
    Collector c({{"components", &kFakeComponentDesc}}, must_complete_tuning());
    standard_rows();
    REQUIRE(run_cycle(c, true).comp.has_value());
    c.ack(); // status-only: the acked sets stay empty and the release lives in memory alone
    c.reconnect(must_complete_tuning());
    const auto held = run_cycle(c, true);
    CHECK(g_comp.calls == 0);
    REQUIRE(held.comp.has_value());
    CHECK(held.comp->status == "not_collected");
    CHECK(held.comp->token == "awaiting_settings");
    c.ack();
    const auto next = run_cycle(c);
    CHECK(g_comp.calls == 1);
    REQUIRE(next.comp.has_value());
    CHECK(next.comp->status == "full");
}

TEST_CASE("component facet: the hold adds no KV key", "[sync][collector][component]") {
    fake_all_supported();
    Collector c(component_plugins(), must_complete_tuning());
    baseline(c);
    set_rows("python", {});
    REQUIRE(run_cycle(c).comp.has_value());
    c.ack();
    g_comp.rc = 1;
    REQUIRE(run_cycle(c).comp.has_value());
    c.ack();
    for (const auto& [key, n] : c.writes) {
        INFO(key);
        CHECK(n > 0);
        CHECK(key.starts_with("sync.installed_software."));
        if (key.find("components") != std::string::npos) {
            const std::string_view tail = std::string_view{key}.substr(key.rfind('.') + 1);
            CHECK((tail == "acked" || tail == "need_full" || tail == "token"));
        }
    }
}

TEST_CASE("component facet: the switches come before the hold, and the hold before the plugin lookup",
          "[sync][collector][component]") {
    fake_all_supported();
    SECTION("the plugin-wide switch off on a new device: disabled, not awaiting_settings") {
        Collector c(component_plugins(), must_complete_tuning());
        c.enabled->set({{"components", false}});
        const auto run = run_cycle(c, true);
        REQUIRE(run.comp.has_value());
        CHECK(run.comp->status == "disabled");
        CHECK(run.comp->token == "switched_off");
    }
    SECTION("no plugin on a new device: awaiting_settings, then not_loaded once the hold releases") {
        Collector c(every_plugin(), must_complete_tuning());
        const auto first = run_cycle(c, true);
        REQUIRE(first.comp.has_value());
        CHECK(first.comp->status == "not_collected");
        CHECK(first.comp->token == "awaiting_settings");
        c.ack();
        const auto second = run_cycle(c);
        REQUIRE(second.comp.has_value());
        CHECK(second.comp->status == "not_collected");
        CHECK(second.comp->token == "not_loaded");
    }
}

TEST_CASE("component sweep: the parser reads ten tokens, unescapes text and reads a non-number as 0",
          "[sync][component][parse]") {
    const yuzu::agent::ComponentKindSet all{true, true, true, true};
    const std::string text = nl({
        "status|sweep|supported|-",
        "status|java|supported|-",
        "status|python|supported|-",
        "status|node|supported|-",
        "status|native|supported|-",
        "status|elsewhere|supported|-", // another action: not counted
        "comp|java|a\\|b|1.0|manifest|/opt/x|-|7|acme", // an escaped pipe, a `-` size
        "comp|java|ten|1.0|manifest|/opt/y|1|2|acme|extra", // ten tokens: dropped, never read as nine
        "comp|node|n|1|package_json|/opt/n|3|4|", // an empty anchor is a value
        "comp|bogus|b|1|manifest|/opt/b|1|2|acme", // not a kind: against every requested kind
    });
    const auto read = yuzu::agent::parse_component_sweep_output(text, all);
    CHECK(read.sweep.found == 1);
    CHECK(read.sweep.level == yuzu::shared::StatusLevel::supported);
    for (const auto& k : read.kinds)
        CHECK(k.status.found == 1);
    REQUIRE(read.kinds[0].rows.size() == 1);
    CHECK(read.kinds[0].rows[0].name == "a|b");
    CHECK(read.kinds[0].rows[0].size == 0);
    CHECK(read.kinds[0].rows[0].mtime == 7);
    CHECK(read.kinds[0].dropped == 2); // the ten-token row, and the stray kind
    REQUIRE(read.kinds[2].rows.size() == 1);
    CHECK(read.kinds[2].dropped == 1); // the stray kind only
    CHECK(read.kinds[1].dropped == 1);
    // Not requested: a status row is still counted, a row of that kind is dropped against the others.
    const auto no_native =
        yuzu::agent::parse_component_sweep_output(text, {true, true, true, false});
    CHECK(no_native.kinds[3].status.found == 1);
    CHECK(no_native.kinds[3].dropped == 0);
}

TEST_CASE("component sweep: the classification runs in its declared order", "[sync][component][parse]") {
    using yuzu::agent::classify_component_sweep;
    using Status = AdaptedRows::Status;
    const yuzu::agent::ComponentKindSet all{true, true, true, true};
    const auto call = [](std::string text, int rc, bool truncated, YuzuResultStatus st,
                         YuzuResultCompleteness comp) {
        yuzu::agent::LocalDispatcher::Result r;
        // every answer that reads as a sweep carries its one coverage row; the cases below are about the rest
        if (text.starts_with("status|") && text.find("coverage|") == std::string::npos)
            text += kCoverageWhole + "\n";
        r.captured = std::move(text);
        r.rc = rc;
        r.truncated = truncated;
        r.result_status = st;
        r.result_completeness = comp;
        return r;
    };
    const std::string ok = nl({"status|sweep|supported|-", "status|java|supported|-",
                               "status|python|supported|-", "status|node|supported|-",
                               "status|native|supported|-"});
    const std::string mount = nl({"status|sweep|constrained|linux:components:mount_table_unreadable",
                                  "status|java|constrained|x", "status|python|constrained|x",
                                  "status|node|constrained|x", "status|native|constrained|x"});
    const std::string planned = nl({"status|sweep|supported|-", "status|java|unsupported|linux:planned",
                                    "status|python|unsupported|linux:planned",
                                    "status|node|unsupported|linux:planned",
                                    "status|native|unsupported|linux:planned"});
    constexpr auto kOk = YUZU_RESULT_STATUS_OK;
    constexpr auto kFull = YUZU_RESULT_COMPLETENESS_FULL;
    constexpr auto kUnknown = YUZU_RESULT_COMPLETENESS_UNKNOWN;
    // (b) outranks everything after it: a bad body under a failed call is the call's failure.
    CHECK(classify_component_sweep(call("junk", 1, true, kOk, kFull), all).token == "rc=1");
    CHECK(classify_component_sweep(call("junk", 0, true, kOk, kFull), all).token == "truncated");
    // (c) outranks (d): a malformed answer is malformed whatever its sweep row says.
    CHECK(classify_component_sweep(call("status|sweep|constrained|a:b:c\n", 0, false, kOk, kFull), all)
              .token == "malformed");
    // (c) a kind answered unsupported with a row, or a dropped line, that names it contradicts
    // itself; a line that names no kind is not counted against it.
    const std::string one_na = nl({"status|sweep|supported|-", "status|java|supported|-",
                                   "status|python|unsupported|linux:planned",
                                   "status|node|supported|-", "status|native|supported|-"});
    for (const char* line : {"comp|python|p|1|metadata|/opt/p|1|2|acme", "comp|python|x"}) {
        INFO(line);
        CHECK(
            classify_component_sweep(call(one_na + line + "\n", 0, false, kOk, kFull), all).token ==
            "malformed");
    }
    const auto bogus = classify_component_sweep(
        call(one_na + "comp|bogus|b\n" + kCoverageWhole + "\n", 0, false, kOk, kFull), all);
    CHECK(bogus.token == "java=part,python=na,node=part,native=part");
    // (d) outranks (f): an unreadable mount table keeps what the server holds, and counts nothing.
    const auto m = classify_component_sweep(call(mount, 0, false, YUZU_RESULT_STATUS_CONSTRAINED, kUnknown), all);
    CHECK(m.status == Status::constrained);
    CHECK(m.token == "mount_table_unreadable");
    CHECK_FALSE(m.completeness_unknown);
    // (d) a budget cause beside no constrained kind row contradicts itself.
    const auto no_kind = classify_component_sweep(
        call(nl({"status|sweep|constrained|linux:components:budget_time",
                 "status|java|supported|-", "status|python|supported|-", "status|node|supported|-",
                 "status|native|supported|-", "comp|java|a|1.0|manifest|/opt/a|1|2|acme"}),
             0, false, kOk, kFull),
        all);
    CHECK(no_kind.token == "malformed");
    CHECK(no_kind.rows.empty());
    // (e) outranks (f): nothing to read when every requested kind has no leg.
    const auto na = classify_component_sweep(
        call(planned, 0, false, YUZU_RESULT_STATUS_UNAVAILABLE, kUnknown), all);
    CHECK(na.status == Status::unsupported);
    CHECK(na.token == "unsupported");
    CHECK_FALSE(na.completeness_unknown);
    // (f) outranks (g): an answer that declares nothing is `unknown`, counted, not `malformed`.
    const auto u = classify_component_sweep(call(ok, 0, false, YUZU_RESULT_STATUS_UNDECLARED, kUnknown), all);
    CHECK(u.token == "unknown");
    CHECK(u.completeness_unknown);
    // (g) beside a constrained row only CONSTRAINED and PARTIAL is believed.
    const std::string part =
        nl({"status|sweep|supported|-", "status|java|constrained|x", "status|python|supported|-",
            "status|node|supported|-", "status|native|supported|-",
            "comp|java|a|1.0|manifest|/opt/a|1|2|acme"});
    for (const auto& [st, completeness] :
         {std::pair{YUZU_RESULT_STATUS_UNAVAILABLE, YUZU_RESULT_COMPLETENESS_PARTIAL},
          std::pair{YUZU_RESULT_STATUS_PERMISSION_DENIED, kFull}}) {
        const auto bad = classify_component_sweep(call(part, 0, false, st, completeness), all);
        CHECK(bad.status == Status::constrained);
        CHECK(bad.token == "malformed");
        CHECK(bad.rows.empty());
    }
    const auto kept = classify_component_sweep(
        call(part, 0, false, YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL),
        all);
    CHECK(kept.status == Status::ok);
    CHECK(kept.token == "java=part");
    CHECK(kept.rows.size() == 1);
    // (h) a clean read of nothing is an empty row-bearing answer with no marker.
    const auto clean = classify_component_sweep(call(ok, 0, false, kOk, kFull), all);
    CHECK(clean.status == Status::ok);
    CHECK(clean.token.empty());
    CHECK(clean.rows.empty());
}

// ---- the pass rows of a slice: gap, gaps_dropped, coverage and cursor ----

namespace {

yuzu::agent::LocalDispatcher::Result slice_call(std::string text, YuzuResultStatus st, YuzuResultCompleteness completeness) {
    yuzu::agent::LocalDispatcher::Result r;
    r.captured = std::move(text);
    r.result_status = st;
    r.result_completeness = completeness;
    return r;
}

const std::string kJavaRow = "comp|java|a|1.0|manifest|/opt/a|1|2|acme";
const std::string kCoveragePartial = "coverage|partial|slices=2|prior_gaps=0|consistency=single_pass";

} // namespace

TEST_CASE("component sweep: the pass rows of a slice are counted, never offered as data and never an unattributed line",
          "[sync][component][parse]") {
    const yuzu::agent::ComponentKindSet all{true, true, true, true};
    const std::string text = nl({
        "status|sweep|supported|-", "status|java|supported|-", "status|python|supported|-",
        "status|node|supported|-", "status|native|supported|-", kJavaRow,
        "gap|/opt/x|dir_unreadable",
        "gap|/opt/y\\|z|name_too_long", // an escaped pipe in a path is one token
        "gaps_dropped|3",
        kCoveragePartial,
        "cursor|cc1.AAAA.BBBB",
    });
    const auto read = yuzu::agent::parse_component_sweep_output(text, all);
    CHECK(read.gaps == 2 + 3);
    CHECK(read.coverage_rows == 1);
    CHECK_FALSE(read.coverage_complete);
    CHECK(read.cursor_rows == 1);
    CHECK(read.cursor == "cc1.AAAA.BBBB");
    for (const auto& k : read.kinds)
        CHECK(k.dropped == 0); // none of them was charged against a kind
    CHECK(read.kinds[0].rows.size() == 1);

    // a row that is not of the shape is an unattributed line, charged against every requested kind
    const std::string bad = nl({"status|sweep|supported|-", "status|java|supported|-", "status|python|supported|-",
                                "status|node|supported|-", "status|native|supported|-", "gap|/opt/x",
                                "coverage|maybe|slices=1|prior_gaps=0|consistency=single_pass", "cursor|", "cursor|a|b"});
    const auto odd = yuzu::agent::parse_component_sweep_output(bad, all);
    CHECK(odd.gaps == 0);
    CHECK(odd.coverage_rows == 0);
    CHECK(odd.cursor_rows == 0);
    for (const auto& k : odd.kinds)
        CHECK(k.dropped == 4);
}

TEST_CASE("component sweep: a slice end with its cursor is an ok answer that carries it; with none it is the shared budget",
          "[sync][component][parse]") {
    using yuzu::agent::classify_component_sweep;
    using Status = AdaptedRows::Status;
    const yuzu::agent::ComponentKindSet all{true, true, true, true};
    constexpr auto kPartial = YUZU_RESULT_COMPLETENESS_PARTIAL;
    constexpr auto kConstrained = YUZU_RESULT_STATUS_CONSTRAINED;
    const auto slice = [](std::initializer_list<std::string> extra) {
        std::vector<std::string> lines{"status|sweep|constrained|linux:components:slice_end",
                                       "status|java|constrained|linux:components:slice_end",
                                       "status|python|supported|-",
                                       "status|node|supported|-",
                                       "status|native|supported|-",
                                       kJavaRow};
        lines.insert(lines.end(), extra.begin(), extra.end());
        std::string out;
        for (const auto& l : lines)
            out += l + "\n";
        return out;
    };

    const auto more = classify_component_sweep(
        slice_call(slice({kCoveragePartial, "cursor|cc1.AAAA.BBBB"}), kConstrained, kPartial), all);
    CHECK(more.status == Status::ok);
    CHECK(more.cursor == "cc1.AAAA.BBBB");
    CHECK(more.rows.size() == 1);
    CHECK(more.token == "java=part"); // not yet the collection's token: no lim=1

    const auto given_up =
        classify_component_sweep(slice_call(slice({kCoveragePartial}), kConstrained, kPartial), all);
    CHECK(given_up.status == Status::ok);
    CHECK(given_up.cursor.empty());
    CHECK(given_up.token == "java=part,lim=1");
    CHECK(given_up.rows.size() == 1);

    // contradictions are malformed, and keep nothing
    const auto malformed = [&](const std::string& text, YuzuResultStatus st = YUZU_RESULT_STATUS_CONSTRAINED,
                               YuzuResultCompleteness completeness = YUZU_RESULT_COMPLETENESS_PARTIAL) {
        const auto a = classify_component_sweep(slice_call(text, st, completeness), all);
        CHECK(a.status == Status::constrained);
        CHECK(a.token == "malformed");
        CHECK(a.rows.empty());
        CHECK(a.cursor.empty());
    };
    malformed(slice({kCoveragePartial, "cursor|cc1.AAAA.BBBB", "cursor|cc1.CCCC.DDDD"}));      // two cursors
    malformed(slice({kCoveragePartial, kCoveragePartial, "cursor|cc1.AAAA.BBBB"}));            // two coverage rows
    malformed(slice({kCoverageWhole, "cursor|cc1.AAAA.BBBB"}));                                // a cursor beside complete
    // a cursor beside a pass that is over
    malformed("status|sweep|supported|-\nstatus|java|supported|-\nstatus|python|supported|-\nstatus|node|supported|-\n"
              "status|native|supported|-\n" + kCoveragePartial + "\ncursor|cc1.AAAA.BBBB\n",
              YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL);
    // a slice end with no kind that still had work
    malformed("status|sweep|constrained|linux:components:slice_end\nstatus|java|supported|-\nstatus|python|supported|-\n"
              "status|node|supported|-\nstatus|native|supported|-\n" + kCoveragePartial + "\ncursor|cc1.AAAA.BBBB\n");
}

TEST_CASE("component sweep: an answer without its coverage row is malformed, never a whole answer",
          "[sync][component][parse]") {
    using yuzu::agent::classify_component_sweep;
    const yuzu::agent::ComponentKindSet all{true, true, true, true};
    const std::string supported = nl({"status|sweep|supported|-", "status|java|supported|-", "status|python|supported|-",
                                      "status|node|supported|-", "status|native|supported|-", kJavaRow});
    const auto none = classify_component_sweep(
        slice_call(supported, YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL), all);
    CHECK(none.token == "malformed");
    CHECK(none.rows.empty());
}

TEST_CASE("component sweep: a place no kind owns, or partial coverage, marks every kind the answer covers",
          "[sync][component][parse]") {
    using yuzu::agent::classify_component_sweep;
    const yuzu::agent::ComponentKindSet all{true, true, true, true};
    const std::string supported = nl({"status|sweep|supported|-", "status|java|supported|-", "status|python|supported|-",
                                      "status|node|supported|-", "status|native|supported|-", kJavaRow});
    constexpr auto kOk = YUZU_RESULT_STATUS_OK;
    constexpr auto kFull = YUZU_RESULT_COMPLETENESS_FULL;
    // the control: complete coverage, nothing unread
    const auto whole = classify_component_sweep(slice_call(supported + kCoverageWhole + "\n", kOk, kFull), all);
    CHECK(whole.token.empty());
    CHECK(whole.cursor.empty());
    for (const std::string& row : {std::string("gap|/opt/x|dir_unreadable"), std::string("gaps_dropped|1"), kCoveragePartial}) {
        INFO(row);
        const std::string cover = row == kCoveragePartial ? std::string{} : kCoverageWhole + "\n";
        const auto a = classify_component_sweep(slice_call(supported + row + "\n" + cover, kOk, kFull), all);
        CHECK(a.status == AdaptedRows::Status::ok);
        CHECK(a.token == "java=part,python=part,node=part,native=part");
        CHECK(a.rows.size() == 1); // the rows it kept are kept
    }
    // one kind's own row names the loss: the others stay whole
    const std::string java_lost = nl({"status|sweep|supported|-", "status|java|constrained|linux:components:dir_unreadable",
                                      "status|python|supported|-", "status|node|supported|-", "status|native|supported|-",
                                      kJavaRow, "gap|/opt/x|dir_unreadable", kCoveragePartial});
    const auto b = classify_component_sweep(
        slice_call(java_lost, YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL), all);
    CHECK(b.token == "java=part");
    // a kind that has no leg is not part
    const std::string no_python = nl({"status|sweep|supported|-", "status|java|supported|-", "status|python|unsupported|linux:planned",
                                      "status|node|supported|-", "status|native|supported|-", kJavaRow, "gap|/opt/x|dir_unreadable",
                                      kCoverageWhole});
    CHECK(classify_component_sweep(slice_call(no_python, kOk, kFull), all).token == "java=part,python=na,node=part,native=part");
}

TEST_CASE("component sweep: a slice refused before anything was walked is its cause, flagged",
          "[sync][component][parse]") {
    using yuzu::agent::classify_component_sweep;
    using Status = AdaptedRows::Status;
    const yuzu::agent::ComponentKindSet all{true, true, true, true};
    constexpr auto kConstrained = YUZU_RESULT_STATUS_CONSTRAINED;
    constexpr auto kPartial = YUZU_RESULT_COMPLETENESS_PARTIAL;
    for (const char* cause : {"walk_in_progress", "device_busy", "bad_cursor"}) {
        INFO(cause);
        const auto a = classify_component_sweep(
            slice_call(std::string("status|sweep|constrained|linux:components:") + cause + "\n", kConstrained, kPartial), all);
        CHECK(a.status == Status::constrained);
        CHECK(a.token == cause);
        CHECK(a.refused);
        CHECK(a.rows.empty());
        CHECK(a.cursor.empty());
    }
    // a sweep row alone with any other cause is not an answer
    const auto other = classify_component_sweep(
        slice_call("status|sweep|constrained|linux:components:mount_table_unreadable\n", kConstrained, kPartial), all);
    CHECK(other.token == "malformed");
    CHECK_FALSE(other.refused);
    // the same cause beside kind rows and no cursor row (the device's load ended a pass the plugin then gave up) is a
    // slice the device ended too: its rows are kept
    const auto given_up = classify_component_sweep(
        slice_call(nl({"status|sweep|constrained|linux:components:device_busy",
                       "status|java|constrained|linux:components:device_busy", "status|python|supported|-",
                       "status|node|supported|-", "status|native|supported|-", kJavaRow, kCoveragePartial}),
                   kConstrained, kPartial),
        all);
    CHECK(given_up.status == Status::ok);
    CHECK(given_up.device_busy);
    CHECK(given_up.rows.size() == 1);
    CHECK_FALSE(given_up.refused);
    // with no requested kind constrained it is not an answer
    const auto nothing_left = classify_component_sweep(
        slice_call(nl({"status|sweep|constrained|linux:components:device_busy", "status|java|supported|-",
                       "status|python|supported|-", "status|node|supported|-", "status|native|supported|-",
                       kCoveragePartial}),
                   YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL),
        all);
    CHECK(nothing_left.token == "malformed");

    // beside the kind rows and a cursor row it is a slice the device ended: its rows are kept, the cursor is not
    // handed on, and the answer says so
    const auto ended = classify_component_sweep(
        slice_call(nl({"status|sweep|constrained|linux:components:device_busy",
                       "status|java|constrained|linux:components:device_busy", "status|python|supported|-",
                       "status|node|supported|-", "status|native|supported|-", kJavaRow, kCoveragePartial,
                       "cursor|cc1.AAAA.BBBB"}),
                   kConstrained, kPartial),
        all);
    CHECK(ended.status == Status::ok);
    CHECK(ended.device_busy);
    CHECK(ended.cursor.empty());
    CHECK(ended.rows.size() == 1);
    CHECK_FALSE(ended.refused);
}

namespace {

// One slice of a pass that goes on: java still has work, `row` is what the slice found, `cursor` is the token
// for the next call.
FakeComponent::Scripted slice_step(const CompFix& row, std::string_view cursor, std::size_t n) {
    return {nl({"status|sweep|constrained|linux:components:slice_end", "status|java|constrained|linux:components:slice_end",
                "status|python|supported|-", "status|node|supported|-", "status|native|supported|-", row.line(),
                "coverage|partial|slices=" + std::to_string(n) + "|prior_gaps=0|consistency=single_pass",
                "cursor|" + std::string(cursor)}),
            true};
}
// One slice the device's load ended: the same rows, the cause is the device's. An empty `cursor` is a pass the plugin
// gave up: no cursor row.
FakeComponent::Scripted busy_step(const CompFix& row, std::string_view cursor, std::size_t n) {
    return {nl({"status|sweep|constrained|linux:components:device_busy", "status|java|constrained|linux:components:device_busy",
                "status|python|supported|-", "status|node|supported|-", "status|native|supported|-", row.line(),
                "coverage|partial|slices=" + std::to_string(n) + "|prior_gaps=0|consistency=not_a_snapshot"}) +
                (cursor.empty() ? std::string{} : "cursor|" + std::string(cursor) + "\n"),
            true};
}
// The last slice of a pass that was clean: nothing constrained, coverage complete, no cursor.
FakeComponent::Scripted last_step(const CompFix& row, std::size_t n) {
    return {nl({"status|sweep|supported|-", "status|java|supported|-", "status|python|supported|-", "status|node|supported|-",
                "status|native|supported|-", row.line(),
                "coverage|complete|slices=" + std::to_string(n) + "|prior_gaps=0|consistency=single_pass"}),
            false};
}
// A refused slice: the sweep row alone.
FakeComponent::Scripted refused_step(std::string_view cause) {
    return {"status|sweep|constrained|linux:components:" + std::string(cause) + "\n", true};
}

constexpr const char* kAllPart = "java=part,python=part,node=part,native=part,lim=1";

} // namespace

TEST_CASE("component facet: a pass of three slices is one collection that hands each cursor to the next call",
          "[sync][collector][component]") {
    fake_all_supported();
    Collector c(component_plugins(), must_complete_tuning());
    release_hold(c);
    g_comp.script = {slice_step(kJar, "cc1.S1.T", 1), slice_step(kPy, "cc1.S2.T", 2), last_step(kLib, 3)};
    c.pass_cooldown();
    const auto got = c.collect();
    REQUIRE(got.has_value());
    CHECK(g_comp.calls == 3);
    CHECK(g_comp.cursors == std::vector<std::string>{"", "cc1.S1.T", "cc1.S2.T"});
    CHECK(g_comp.kinds == std::vector<std::string>(3, "java,python,node,native"));
    const auto secs = sections_of(got->first);
    const V3Sec* sec = find_sec(secs, kFacetComp);
    REQUIRE(sec != nullptr);
    CHECK(sec->status == "full");
    CHECK(sec->token.empty()); // the last slice's verdict: nothing was lost
    CHECK(sorted_bodies(sec->comps) == bodies({kJar, kPy, kLib}));
    // a cursor is held between two calls only
    CHECK(got->first.find("cc1.") == std::string::npos);
    for (const auto& [key, value] : c.kv)
        CHECK(value.find("cc1.") == std::string::npos);
}

TEST_CASE("component facet: a row the parser dropped in an earlier slice leaves its kind partial after a clean last slice",
          "[sync][collector][component]") {
    fake_all_supported();
    Collector c(component_plugins(), must_complete_tuning());
    release_hold(c);
    auto first = slice_step(kJar, "cc1.S1.T", 1);
    first.text += "comp|java|short\n"; // a `comp` row of the wrong width: dropped against java
    g_comp.script = {first, last_step(kLib, 2)};
    const auto run = run_cycle(c, true);
    REQUIRE(run.comp.has_value());
    CHECK(g_comp.calls == 2);
    CHECK(run.comp->status == "full");
    CHECK(run.comp->token == "java=part"); // the last slice alone reads clean: nothing in it names a loss
    CHECK(sorted_bodies(run.comp->comps) == bodies({kJar, kLib}));

    // the same two slices with no dropped row read whole: the mark is the drop's, not the pass's
    fake_all_supported();
    Collector clean(component_plugins(), must_complete_tuning());
    release_hold(clean);
    g_comp.script = {slice_step(kJar, "cc1.S1.T", 1), last_step(kLib, 2)};
    const auto whole = run_cycle(clean, true);
    REQUIRE(whole.comp.has_value());
    CHECK(whole.comp->token.empty());
}

TEST_CASE("component facet: merge_component_loss adds part for each lost kind the token does not mark and keeps the "
          "rest in table order",
          "[sync][table]") {
    const auto lost_of = [](std::initializer_list<std::size_t> kinds) {
        yuzu::agent::ComponentKindSet lost{};
        for (const std::size_t i : kinds)
            lost[i] = true;
        return lost;
    };
    using yuzu::agent::merge_component_loss;
    CHECK(merge_component_loss("", {}).empty());
    CHECK(merge_component_loss("", lost_of({0})) == "java=part");
    CHECK(merge_component_loss("", lost_of({3, 1})) == "python=part,native=part");
    CHECK(merge_component_loss("node=part", lost_of({0})) == "java=part,node=part");
    CHECK(merge_component_loss("java=part", lost_of({0})) == "java=part");
    CHECK(merge_component_loss("java=part,python=na,node=off,lim=1", lost_of({0, 1, 2, 3})) ==
          "java=part,python=na,node=off,native=part,lim=1"); // an unsupported or switched-off kind stays so
    CHECK(merge_component_loss("python=na,lim=1", lost_of({0})) == "java=part,python=na,lim=1");
    CHECK(merge_component_loss("lim=1", {}) == "lim=1");
}

TEST_CASE("component facet: a sweep call names only the kinds and the cursor, and a cursor reaches no stored value or "
          "section",
          "[sync][collector][component]") {
    const std::vector<std::vector<FakeComponent::Scripted>> passes = {
        {slice_step(kJar, "cc1.S1.T", 1), slice_step(kPy, "cc1.S2.T", 2), last_step(kLib, 3)}, // finished
        {slice_step(kJar, "cc1.S1.T", 1), refused_step("walk_in_progress")},                    // refused after one slice
        {slice_step(kJar, "cc1.S1.T", 1), busy_step(kPy, "cc1.S2.T", 2)},                       // ended by the device
    };
    for (const auto& script : passes) {
        fake_all_supported();
        Collector c(component_plugins(), must_complete_tuning());
        release_hold(c);
        g_comp.script = script;
        const auto run = run_cycle(c, true);
        REQUIRE(run.comp.has_value());
        REQUIRE(g_comp.calls >= 2);
        for (const auto& keys : g_comp.param_keys) // no root, no budget, no path: the operator's parameters stay with the operator
            for (const auto& key : keys)
                CHECK((key == "kinds" || key == "cursor"));
        for (const auto& [key, value] : c.kv)
            CHECK(value.find("cc1.") == std::string::npos);
        for (const auto& body : run.comp->comps)
            CHECK(body.find("cc1.") == std::string::npos);
        CHECK(run.comp->token.find("cc1.") == std::string::npos);
    }
}

TEST_CASE("component facet: a slice refused after the first ends the pass unfinished, with the rows so far",
          "[sync][collector][component]") {
    for (const char* cause : {"device_busy", "walk_in_progress", "bad_cursor"}) {
        INFO(cause);
        fake_all_supported();
        Collector c(component_plugins(), must_complete_tuning());
        release_hold(c);
        g_comp.script = {slice_step(kJar, "cc1.S1.T", 1), refused_step(cause)};
        const auto run = run_cycle(c, true);
        CHECK(g_comp.calls == 2);
        REQUIRE(run.comp.has_value());
        CHECK(run.comp->status == "full");
        CHECK(run.comp->token == kAllPart);
        CHECK(run.comp->comps == std::vector<std::string>{kJar.body()});
    }
}

TEST_CASE("component facet: a slice the device ended keeps its rows and ends the collection unfinished, handing on no cursor",
          "[sync][collector][component]") {
    for (const bool first : {true, false}) {
        for (const bool with_cursor : {true, false}) {
            INFO((first ? "the first slice" : "a later slice") << (with_cursor ? ", a cursor" : ", no cursor"));
            fake_all_supported();
            Collector c(component_plugins(), must_complete_tuning());
            release_hold(c);
            g_comp.script =
                first ? std::vector<FakeComponent::Scripted>{busy_step(kJar, with_cursor ? "cc1.S1.T" : "", 1)}
                      : std::vector<FakeComponent::Scripted>{slice_step(kJar, "cc1.S1.T", 1),
                                                             busy_step(kPy, with_cursor ? "cc1.S2.T" : "", 2)};
            const auto run = run_cycle(c, true);
            CHECK(g_comp.calls == (first ? 1 : 2)); // no slice follows the busy one
            REQUIRE(run.comp.has_value());
            CHECK(run.comp->status == "full");
            CHECK(run.comp->token == kAllPart);
            CHECK(sorted_bodies(run.comp->comps) == (first ? bodies({kJar}) : bodies({kJar, kPy})));
            CHECK(c.kv.at("sync.installed_software.components_busy_slices_total") == "1");
            for (const auto& [key, value] : c.kv)
                CHECK(value.find("cc1.") == std::string::npos);
        }
    }
}

TEST_CASE("component facet: a refusal of the first slice walked nothing and is status-only",
          "[sync][collector][component]") {
    fake_all_supported();
    Collector c(component_plugins(), must_complete_tuning());
    baseline(c);
    const std::string acked_before = c.kv[comp_key("acked")];
    g_comp.calls = 0; // the script is read from its first step
    g_comp.script = {refused_step("device_busy")};
    const auto run = run_cycle(c);
    CHECK(g_comp.calls == 1);
    REQUIRE(run.comp.has_value());
    CHECK(run.comp->status == "constrained");
    CHECK(run.comp->token == "device_busy");
    CHECK(run.comp->comps.empty());
    CHECK(c.kv[comp_key("acked")] == acked_before);
}

TEST_CASE("component facet: a slice that is not an answer ends the collection status-only and keeps no rows",
          "[sync][collector][component]") {
    fake_all_supported();
    Collector c(component_plugins(), must_complete_tuning());
    release_hold(c);
    g_comp.script = {slice_step(kJar, "cc1.S1.T", 1), {"not the grammar\n", false}};
    const auto run = run_cycle(c, true);
    CHECK(g_comp.calls == 2);
    REQUIRE(run.comp.has_value());
    CHECK(run.comp->status == "constrained");
    CHECK(run.comp->token == "malformed");
    CHECK(run.comp->comps.empty());
}

TEST_CASE("component facet: a pass still going after eight slices ends unfinished",
          "[sync][collector][component]") {
    fake_all_supported();
    Collector c(component_plugins(), must_complete_tuning());
    release_hold(c);
    std::vector<CompFix> found;
    for (std::size_t n = 1; n <= 9; ++n) {
        found.push_back({"java", "j" + std::to_string(n) + ".jar"});
        g_comp.script.push_back(slice_step(found.back(), "cc1.S" + std::to_string(n) + ".T", n));
    }
    const auto run = run_cycle(c, true);
    CHECK(g_comp.calls == 8);
    REQUIRE(run.comp.has_value());
    CHECK(run.comp->token == kAllPart);
    found.pop_back(); // the ninth slice was never asked for
    CHECK(sorted_bodies(run.comp->comps) == bodies(found));
}

TEST_CASE("component facet: no slice starts with less than one slice limit of the pass bound left",
          "[sync][collector][component]") {
    // six minutes of pass, one of slice: a slice starts up to five minutes in
    for (const auto [first_slice, calls] : {std::pair{std::chrono::seconds{301}, 1},
                                            std::pair{std::chrono::seconds{299}, 2}}) {
        INFO("the first slice takes " << first_slice.count() << " s");
        fake_all_supported();
        Collector c(component_plugins(), must_complete_tuning());
        release_hold(c);
        g_comp.script = {slice_step(kJar, "cc1.S1.T", 1), slice_step(kPy, "cc1.S2.T", 2), last_step(kLib, 3)};
        g_comp.on_call = [&c, first_slice] { c.now += first_slice; }; // the fake clock the collector reads
        const auto run = run_cycle(c, true);
        CHECK(g_comp.calls == calls);
        REQUIRE(run.comp.has_value());
        CHECK(run.comp->token == kAllPart);
        CHECK(run.comp->comps.size() == static_cast<std::size_t>(calls));
    }
}

TEST_CASE("component facet: a path two slices read differently is kept once and marks its kind partial",
          "[sync][collector][component]") {
    fake_all_supported();
    Collector c(component_plugins(), must_complete_tuning());
    release_hold(c);
    CompFix changed = kJar; // the same path, found again with another version: the tree moved under the pass
    changed.version = "2.0";
    g_comp.script = {slice_step(kJar, "cc1.S1.T", 1), slice_step(changed, "cc1.S2.T", 2), last_step(kLib, 3)};
    const auto run = run_cycle(c, true);
    CHECK(g_comp.calls == 3);
    REQUIRE(run.comp.has_value());
    CHECK(run.comp->status == "full");
    CHECK(run.comp->token == "java=part");
    CHECK(run.comp->comps.size() == 2); // one of the two java rows, and the native one
}

TEST_CASE("component facet: a kind with no leg stays na when a pass ends unfinished",
          "[sync][collector][component]") {
    fake_all_supported();
    Collector c(component_plugins(), must_complete_tuning());
    release_hold(c);
    c.enabled->set({{"components_native", false}});
    g_comp.script = {
        {nl({"status|sweep|constrained|linux:components:slice_end", "status|java|constrained|linux:components:slice_end",
             "status|python|unsupported|linux:planned", "status|node|supported|-", kJar.line(),
             "coverage|partial|slices=1|prior_gaps=0|consistency=single_pass", "cursor|cc1.S1.T"}),
         true},
        refused_step("device_busy")};
    const auto run = run_cycle(c, true);
    REQUIRE(run.comp.has_value());
    CHECK(run.comp->token == "java=part,python=na,node=part,native=off,lim=1");
}

TEST_CASE("component facet: a stop before the first slice walks nothing and is status-only",
          "[sync][collector][component]") {
    fake_all_supported();
    Collector c(component_plugins(), must_complete_tuning());
    baseline(c);
    const std::string acked_before = c.kv[comp_key("acked")];
    g_comp.calls = 0;
    c.stopping = true;
    const auto run = run_cycle(c);
    CHECK(g_comp.calls == 0);
    REQUIRE(run.comp.has_value());
    CHECK(run.comp->status == "constrained");
    CHECK(run.comp->token == "stopped");
    CHECK(run.comp->comps.empty());
    CHECK(c.kv[comp_key("acked")] == acked_before);
}

TEST_CASE("component facet: a stop between slices walks no further and is status-only, keeping the acked set",
          "[sync][collector][component]") {
    fake_all_supported();
    Collector c(component_plugins(), must_complete_tuning());
    baseline(c);
    const std::string acked_before = c.kv[comp_key("acked")];
    g_comp.calls = 0;
    g_comp.script = {slice_step(kJar, "cc1.S1.T", 1), slice_step(kPy, "cc1.S2.T", 2), last_step(kLib, 3)};
    g_comp.on_call = [&c] { c.stopping = g_comp.calls == 2; }; // the stop arrives during the second slice
    const auto run = run_cycle(c);
    CHECK(g_comp.calls == 2); // no third slice
    REQUIRE(run.comp.has_value());
    CHECK(run.comp->status == "constrained");
    CHECK(run.comp->token == "stopped");
    CHECK(run.comp->comps.empty());
    CHECK(c.kv[comp_key("acked")] == acked_before);
}

TEST_CASE("component facet: a refused slice and a busy slice each bump their own persisted count, published as "
          "heartbeat tags",
          "[sync][collector][component]") {
    const std::string kRefused = "sync.installed_software.components_refused_slices_total";
    const std::string kBusy = "sync.installed_software.components_busy_slices_total";
    fake_all_supported();
    Collector c(component_plugins(), must_complete_tuning());
    release_hold(c);
    // each pass runs on a rebuilt source over the same KV: a count that was not reloaded would restart
    const auto pass = [&c](std::vector<FakeComponent::Scripted> script) {
        c.reconnect(must_complete_tuning());
        g_comp.calls = 0;
        g_comp.script = std::move(script);
        run_cycle(c, true);
    };
    pass({slice_step(kJar, "cc1.S1.T", 1), refused_step("walk_in_progress")});
    CHECK(c.kv.at(kRefused) == "1");
    CHECK(c.kv.count(kBusy) == 0);
    pass({busy_step(kJar, "cc1.S1.T", 1)});
    CHECK(c.kv.at(kRefused) == "1");
    CHECK(c.kv.at(kBusy) == "1");
    pass({refused_step("device_busy")}); // a refused first slice counts as refused, never as busy
    CHECK(c.kv.at(kRefused) == "2");
    CHECK(c.kv.at(kBusy) == "1");

    std::map<std::string, std::string> tags;
    yuzu::agent::emit_sync_component_slice_tags(tags, [&c](const std::string& k) -> std::optional<std::string> {
        const auto it = c.kv.find(k);
        return it == c.kv.end() ? std::nullopt : std::optional<std::string>(it->second);
    });
    CHECK(tags == std::map<std::string, std::string>{
                      {"yuzu.sync.installed_software.components_refused_slices_total", "2"},
                      {"yuzu.sync.installed_software.components_busy_slices_total", "1"}});
}

TEST_CASE("component facet: eight full slices never read more captured text than the pass bound",
          "[sync][collector][component]") {
    fake_all_supported();
    Collector c(component_plugins(), must_complete_tuning());
    release_hold(c);
    for (std::size_t n = 1; n <= yuzu::agent::kComponentMaxSlices + 1; ++n) {
        auto step = slice_step({"java", "j" + std::to_string(n) + ".jar"}, "cc1.S" + std::to_string(n) + ".T", n);
        // filled to just under the per-call cap, by a row the collector counts and drops
        step.text += "gap|fixture|" + std::string(yuzu::agent::kInventoryCaptureCap - step.text.size() - 256, 'x') + "\n";
        g_comp.script.push_back(std::move(step));
    }
    const auto run = run_cycle(c, true);
    CHECK(g_comp.calls == static_cast<int>(yuzu::agent::kComponentMaxSlices)); // the ninth is never asked for
    REQUIRE(run.comp.has_value());
    CHECK(run.comp->comps.size() == yuzu::agent::kComponentMaxSlices);
    const auto read = std::stoull(run.comp->bytes_read);
    CHECK(read <= yuzu::agent::kComponentPassCaptureBytes);
    CHECK(read > yuzu::agent::kComponentPassCaptureBytes - yuzu::agent::kComponentMaxSlices * 512); // they were full
}
