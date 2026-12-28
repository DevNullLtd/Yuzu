// test_plugin_config_parsers.cpp — fixture tests for the pure plugin config
// key grammar / value caps / kill-switch scope normalization / secret
// redaction helpers (PR1.5b). OS-independent: no I/O, no store, no httplib,
// no pg — plugin_config_parsers.hpp has zero includes of any of those, and
// these tests spawn nothing.

#include "capability_decls/core_dispatch_capabilities.hpp"
#include "plugin_config_parsers.hpp"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <unordered_set>
#include <vector>

using namespace yuzu::server::plugin_config;

// ── Identifier grammar ──────────────────────────────────────────────────

TEST_CASE("is_valid_identifier accepts lowercase alnum/underscore starting with a letter",
          "[server][config]") {
    CHECK(is_valid_identifier("email"));
    CHECK(is_valid_identifier("email_gateway"));
    CHECK(is_valid_identifier("a"));
    CHECK(is_valid_identifier("a1"));
    CHECK(is_valid_identifier(std::string(kMaxIdentifierBytes, 'a')));
}

TEST_CASE("is_valid_identifier rejects empty, oversized, uppercase, leading-digit, hyphen, dot",
          "[server][config]") {
    CHECK_FALSE(is_valid_identifier(""));
    CHECK_FALSE(is_valid_identifier(std::string(kMaxIdentifierBytes + 1, 'a')));
    CHECK_FALSE(is_valid_identifier("Email"));
    CHECK_FALSE(is_valid_identifier("1email"));
    CHECK_FALSE(is_valid_identifier("email-gateway"));
    CHECK_FALSE(is_valid_identifier("email.gateway"));
    CHECK_FALSE(is_valid_identifier("_email"));
    CHECK_FALSE(is_valid_identifier("email "));
}

TEST_CASE("is_valid_key accepts dot-segmented identifiers, rejects leading/trailing/doubled dots",
          "[server][config]") {
    CHECK(is_valid_key("host"));
    CHECK(is_valid_key("smtp.host"));
    CHECK(is_valid_key("smtp.host.port"));
    CHECK_FALSE(is_valid_key(""));
    CHECK_FALSE(is_valid_key(".host"));
    CHECK_FALSE(is_valid_key("host."));
    CHECK_FALSE(is_valid_key("smtp..host"));
    CHECK_FALSE(is_valid_key(std::string(kMaxKeyBytes + 1, 'a')));
    CHECK_FALSE(is_valid_key("smtp.Host"));
}

TEST_CASE("parse_plugin_key round-trips through canonical_plugin_key", "[server][config]") {
    auto pk = parse_plugin_key("email", "smtp.host");
    REQUIRE(pk.has_value());
    CHECK(pk->plugin == "email");
    CHECK(pk->key == "smtp.host");
    CHECK(canonical_plugin_key(*pk) == "email.smtp.host");
}

TEST_CASE("parse_plugin_key rejects an invalid plugin or key", "[server][config]") {
    CHECK_FALSE(parse_plugin_key("Email", "host").has_value());
    CHECK_FALSE(parse_plugin_key("email", "").has_value());
    CHECK_FALSE(parse_plugin_key("", "host").has_value());
}

// ── Value caps ───────────────────────────────────────────────────────────

TEST_CASE("is_valid_config_value enforces the size cap and rejects an embedded NUL",
          "[server][config]") {
    CHECK(is_valid_config_value(""));
    CHECK(is_valid_config_value(std::string(kMaxConfigValueBytes, 'x')));
    CHECK_FALSE(is_valid_config_value(std::string(kMaxConfigValueBytes + 1, 'x')));
    std::string with_nul = "abc";
    with_nul.push_back('\0');
    with_nul += "def";
    CHECK_FALSE(is_valid_config_value(with_nul));
}

TEST_CASE("is_valid_secret_value requires non-empty and enforces the size cap, NUL is fine",
          "[server][config]") {
    CHECK_FALSE(is_valid_secret_value(""));
    CHECK(is_valid_secret_value("s"));
    CHECK(is_valid_secret_value(std::string(kMaxSecretValueBytes, 'x')));
    CHECK_FALSE(is_valid_secret_value(std::string(kMaxSecretValueBytes + 1, 'x')));
    std::string with_nul = "abc";
    with_nul.push_back('\0');
    with_nul += "def";
    CHECK(is_valid_secret_value(with_nul)); // secrets are opaque bytes, not TEXT
}

TEST_CASE("has_embedded_nul finds a NUL anywhere in the string", "[server][config]") {
    CHECK_FALSE(has_embedded_nul("clean"));
    std::string s = "a";
    s.push_back('\0');
    CHECK(has_embedded_nul(s));
}

// ── Kill-switch scope ────────────────────────────────────────────────────

TEST_CASE("parse_kill_switch_scope: empty action is whole-plugin, non-empty must be an identifier",
          "[server][config]") {
    auto whole = parse_kill_switch_scope("email", "");
    REQUIRE(whole.has_value());
    CHECK(whole->plugin == "email");
    CHECK(whole->action.empty());

    auto one = parse_kill_switch_scope("email", "send");
    REQUIRE(one.has_value());
    CHECK(one->action == "send");

    CHECK_FALSE(parse_kill_switch_scope("email", "send.now").has_value()); // action is one segment
    CHECK_FALSE(parse_kill_switch_scope("Email", "send").has_value());
}

TEST_CASE("is_reserved_plugin_name accepts __<identifier>__, rejects malformed reserved forms",
          "[server][config]") {
    CHECK(is_reserved_plugin_name("__guard__"));
    CHECK(is_reserved_plugin_name("__observation__"));
    CHECK(is_reserved_plugin_name("__a__")); // minimal valid inner identifier

    CHECK_FALSE(is_reserved_plugin_name("__"));         // no inner identifier at all
    CHECK_FALSE(is_reserved_plugin_name("____"));       // inner span is empty, not "_"
    CHECK_FALSE(is_reserved_plugin_name("__GUARD__"));  // inner must itself be valid (lowercase)
    CHECK_FALSE(is_reserved_plugin_name("_guard_"));    // single-underscore sentinel doesn't count
    CHECK_FALSE(is_reserved_plugin_name("guard__"));    // missing leading sentinel
    CHECK_FALSE(is_reserved_plugin_name("__guard"));    // missing trailing sentinel
    CHECK_FALSE(is_reserved_plugin_name("__gu.ard__")); // inner must be one identifier, no dots
    CHECK_FALSE(is_reserved_plugin_name("__1guard__")); // inner leading-digit rejected
    CHECK_FALSE(is_reserved_plugin_name(""));
    CHECK_FALSE(is_reserved_plugin_name("guard"));
}

TEST_CASE("is_reserved_plugin_name: maximal length is 68 bytes (4 sentinel + "
          "kMaxIdentifierBytes inner) — the exact bound the MCP tool schemas advertise "
          "(#3265 governance Gate 3, quality-engineer)",
          "[server][config]") {
    const std::string max_inner(kMaxIdentifierBytes, 'a');
    const std::string max_reserved = "__" + max_inner + "__";
    REQUIRE(max_reserved.size() == 68);
    CHECK(is_reserved_plugin_name(max_reserved));

    // One byte over the inner cap: is_valid_identifier rejects the inner
    // span, so the whole reserved name is rejected too — 69 bytes total is
    // never a valid kill-switch plugin name.
    const std::string over_inner(kMaxIdentifierBytes + 1, 'a');
    const std::string over_reserved = "__" + over_inner + "__";
    CHECK_FALSE(is_reserved_plugin_name(over_reserved));
}

TEST_CASE("parse_kill_switch_scope: #3265 — accepts a reserved-namespace plugin name so a "
          "system_reserved dispatch capability like __guard__.push_rules can be kill-switch "
          "addressed at all",
          "[server][config]") {
    auto whole = parse_kill_switch_scope("__guard__", "");
    REQUIRE(whole.has_value());
    CHECK(whole->plugin == "__guard__");
    CHECK(whole->action.empty());

    auto action = parse_kill_switch_scope("__guard__", "push_rules");
    REQUIRE(action.has_value());
    CHECK(action->plugin == "__guard__");
    CHECK(action->action == "push_rules");

    // Malformed reserved forms still fail — this isn't "anything starting
    // with underscore", it's specifically the __<identifier>__ convention.
    CHECK_FALSE(parse_kill_switch_scope("__GUARD__", "push_rules").has_value());
    CHECK_FALSE(parse_kill_switch_scope("_guard_", "push_rules").has_value());
    CHECK_FALSE(parse_kill_switch_scope("__", "push_rules").has_value());

    // Action segment grammar is unchanged even under a reserved plugin name —
    // still one identifier, never a dotted key.
    CHECK_FALSE(parse_kill_switch_scope("__guard__", "push.rules").has_value());
}

TEST_CASE("kill_switch_scope_key for a reserved plugin name: <plugin> or <plugin>.<action>, "
          "same form as an ordinary plugin",
          "[server][config]") {
    CHECK(kill_switch_scope_key({"__guard__", ""}) == "__guard__");
    CHECK(kill_switch_scope_key({"__guard__", "push_rules"}) == "__guard__.push_rules");
}

TEST_CASE("#3265 asymmetry: config/secret addressing does NOT accept a reserved-namespace "
          "plugin name — only the kill-switch scope grammar does",
          "[server][config]") {
    CHECK_FALSE(is_valid_identifier("__guard__"));
    CHECK_FALSE(parse_plugin_key("__guard__", "some_key").has_value());
}

TEST_CASE("kill_switch_scope_key is <plugin> for whole-plugin, <plugin>.<action> otherwise",
          "[server][config]") {
    CHECK(kill_switch_scope_key({"email", ""}) == "email");
    CHECK(kill_switch_scope_key({"email", "send"}) == "email.send");
}

TEST_CASE("kill_switch_scope_key never collides a plugin-level and an action-level scope",
          "[server][config]") {
    // A plugin literally named "email.send" cannot exist (plugin grammar
    // forbids dots), so the two scope kinds cannot collide via this route —
    // pin that the two keys stay textually distinct for the pairs that DO
    // parse.
    const auto plugin_level = kill_switch_scope_key({"email", ""});
    const auto action_level = kill_switch_scope_key({"email", "send"});
    CHECK(plugin_level != action_level);
}

TEST_CASE("is_valid_reason enforces the size cap and rejects control characters",
          "[server][config]") {
    CHECK(is_valid_reason(""));
    CHECK(is_valid_reason("incident #1234, throttling outbound mail"));
    CHECK(is_valid_reason(std::string(kMaxReasonBytes, 'x')));
    CHECK_FALSE(is_valid_reason(std::string(kMaxReasonBytes + 1, 'x')));
    CHECK_FALSE(is_valid_reason(std::string("bad\r\ninjected header")));
    CHECK_FALSE(is_valid_reason(std::string(1, '\0')));
    CHECK(is_valid_reason("tab\tallowed"));
}

TEST_CASE("is_valid_actor enforces non-empty, size cap, and no control characters",
          "[server][config]") {
    CHECK(is_valid_actor("alice"));
    CHECK(is_valid_actor("oidc:https://idp.example#sub-123"));
    CHECK(is_valid_actor("engine:svc-slug"));
    CHECK_FALSE(is_valid_actor(""));
    CHECK_FALSE(is_valid_actor(std::string(kMaxActorBytes + 1, 'a')));
    CHECK_FALSE(is_valid_actor(std::string("alice\n")));
}

// ── Secret redaction ─────────────────────────────────────────────────────

TEST_CASE("redact_secret_for_audit never embeds a value — its signature has no value parameter",
          "[server][config]") {
    PluginKey pk{"email", "smtp.password"};
    const std::string detail = redact_secret_for_audit(pk);
    CHECK(detail.find("email") != std::string::npos);
    CHECK(detail.find("smtp.password") != std::string::npos);
    CHECK(detail.find(std::string(kRedactedSecretPlaceholder)) != std::string::npos);
    // There is no plaintext anywhere for this assertion to even look for —
    // the function signature makes leaking one structurally impossible; this
    // pins the placeholder text stays present so a future edit can't quietly
    // drop it.
}

TEST_CASE("redact_secret_for_log never embeds a value — its signature has no value parameter",
          "[server][config]") {
    PluginKey pk{"email", "smtp.password"};
    const std::string line = redact_secret_for_log(pk);
    CHECK(line.find("email") != std::string::npos);
    CHECK(line.find("smtp.password") != std::string::npos);
    CHECK(line.find(std::string(kRedactedSecretPlaceholder)) != std::string::npos);
}

// ── #3265 governance Gate 3 (architect): permanent regression-prevention ──
//
// The bug this file's other #3265 tests pin (__guard__.push_rules
// permanently kill-switched) was a silent, undetected mismatch between the
// dispatch capability catalogue and the kill-switch scope grammar — nothing
// asserted that every system_reserved row was even ADDRESSABLE by a kill
// switch. A future capdecls row using a plugin name neither
// is_valid_identifier nor is_reserved_plugin_name accepts would reproduce
// the identical failure mode (permanently denied, 202 on the wire, no red
// test) undetected by every OTHER test in this file, which only exercise
// literal example names. This iterates the REAL catalogue so the sink is
// closed once, not per-instance — mirrors the H2/G9 enum<->support-array
// binding precedent for the same class of drift.

TEST_CASE("#3265: every system_reserved dispatch capability's (plugin, action) is "
          "kill-switch-addressable — a permanent guard against a future capdecls row "
          "reproducing the __guard__ regression",
          "[server][config]") {
    for (const auto& cap : yuzu::server::capdecls::core_dispatch_capabilities()) {
        INFO("plugin=" << cap.plugin << " action=" << cap.action);
        CHECK(parse_kill_switch_scope(cap.plugin, cap.action).has_value());
    }
}

// ── #5294: per-OS kill-switch scope + resolver ───────────────────────────

TEST_CASE("is_valid_agent_os / parse_kill_switch_scope: os is the closed set windows|linux|darwin",
          "[plugin_config][parsers][killswitch]") {
    for (const char* ok : {"windows", "linux", "darwin"}) {
        CHECK(is_valid_agent_os(ok));
        auto s = parse_kill_switch_scope("email", "send", ok);
        REQUIRE(s.has_value());
        CHECK(s->os == ok);
    }
    for (const std::string bad :
         {std::string("Windows"), std::string("macos"), std::string("windwos"),
          std::string("win-dows"), std::string("@"), std::string(65, 'a')}) {
        CHECK_FALSE(is_valid_agent_os(bad));
        CHECK_FALSE(parse_kill_switch_scope("email", "", bad).has_value());
    }
    CHECK(parse_kill_switch_scope("email", "", "").has_value()); // empty = all OSes
    // The os grammar is independent of the plugin grammar.
    CHECK(parse_kill_switch_scope("__guard__", "", "windows").has_value());
}

TEST_CASE("kill_switch_scope_key appends @<os> and never collides with an identifier key",
          "[plugin_config][parsers][killswitch]") {
    CHECK(kill_switch_scope_key({"p", "", ""}) == "p");
    CHECK(kill_switch_scope_key({"p", "a", ""}) == "p.a");
    CHECK(kill_switch_scope_key({"p", "", "windows"}) == "p@windows");
    CHECK(kill_switch_scope_key({"p", "a", "windows"}) == "p.a@windows");
    CHECK_FALSE(is_valid_identifier("p@windows"));
}

TEST_CASE("resolve_kill_switch: base layer ANDed with the per-OS layer",
          "[plugin_config][parsers][killswitch]") {
    using Rows = std::vector<KillSwitchRowView>;
    using Set = std::unordered_set<std::string>;
    const auto resolve = [](std::string_view action, const Rows& rows) {
        return resolve_kill_switch(action, rows);
    };

    CHECK(resolve("a", {}) == Set{});
    // plugin row OFF -> killed for everyone.
    CHECK_FALSE(resolve("a", {{"", "", false}}).has_value());
    // action row ON over plugin row OFF -> existing override preserved.
    CHECK(resolve("a", {{"", "", false}, {"a", "", true}}) == Set{});
    // plugin ON + plugin@windows OFF -> windows withheld.
    CHECK(resolve("a", {{"", "", true}, {"", "windows", false}}) == Set{"windows"});
    // action@windows ON beats plugin@windows OFF inside the OS layer.
    CHECK(resolve("a", {{"", "windows", false}, {"a", "windows", true}}) == Set{});
    // per-OS ON never widens an OFF plugin row.
    CHECK_FALSE(resolve("a", {{"", "", false}, {"", "windows", true}}).has_value());
    // rows for a different action are ignored.
    CHECK(resolve("a", {{"b", "", false}, {"b", "linux", false}}) == Set{});
}

TEST_CASE("resolve_kill_switch: the documented files search stop command beats an action-level ON row",
          "[plugin_config][parsers][killswitch]") {
    using Rows = std::vector<KillSwitchRowView>;
    using Set = std::unordered_set<std::string>;
    // An operator-set action ON row: a plugin-level OFF alone leaves the search running,
    // which is why the README, upgrading.md and the changelog name the action-level row.
    CHECK(resolve_kill_switch("search", Rows{{"search", "", true}, {"", "", false}}) == Set{});
    // PUT ...?action=search {"enabled":false} writes the same (search, "") key, so it
    // replaces the ON row and the search is off on every OS whatever else is stored.
    CHECK_FALSE(resolve_kill_switch("search", Rows{{"search", "", false}, {"", "", true},
                                                   {"search", "windows", true}})
                    .has_value());
    // The Windows leg: search@windows ON overrides plugin@windows OFF ...
    CHECK(resolve_kill_switch("search", Rows{{"search", "windows", true}, {"", "windows", false}}) ==
          Set{});
    // ... and ?action=search&os=windows OFF withholds Windows only.
    CHECK(resolve_kill_switch("search", Rows{{"search", "windows", false}, {"", "windows", true}}) ==
          Set{"windows"});
}

// ── kill_switch_set_detail: the reason reaches the audit evidence ────────────

TEST_CASE("kill_switch_set_detail without a reason is the unchanged evidence format",
          "[server][config][killswitch]") {
    const KillSwitchScope plain{"echo", "sql", ""};
    CHECK(kill_switch_set_detail(plain, false) == "enabled=false");
    CHECK(kill_switch_set_detail(plain, true, "") == "enabled=true");
    CHECK(kill_switch_set_detail(KillSwitchScope{"__guard__", "", ""}, false) ==
          "enabled=false, protective_exempt=true");
    // A plugin-level firewall row exempts the protective four but still gates state and rules:
    // labelled `partial`, never the complete-exemption `true`. An action-level firewall row is
    // exact.
    CHECK(kill_switch_set_detail(KillSwitchScope{"firewall", "", ""}, false) ==
          "enabled=false, protective_exempt=partial");
    CHECK(kill_switch_set_detail(KillSwitchScope{"Firewall", "", "linux"}, true, "drill") ==
          "enabled=true, protective_exempt=partial, reason=\"drill\"");
    CHECK(kill_switch_set_detail(KillSwitchScope{"firewall", "release", ""}, false) ==
          "enabled=false, protective_exempt=true");
    CHECK(kill_switch_set_detail(KillSwitchScope{"firewall", "state", ""}, false) ==
          "enabled=false");
}

TEST_CASE("kill_switch_set_detail appends a quoted, bounded, control-stripped reason",
          "[server][config][killswitch]") {
    const KillSwitchScope plain{"echo", "sql", ""};
    CHECK(kill_switch_set_detail(plain, false, "incident INC-42") ==
          "enabled=false, reason=\"incident INC-42\"");
    // Protective marker first, then the reason.
    CHECK(kill_switch_set_detail(KillSwitchScope{"__guard__", "", ""}, false, "drill") ==
          "enabled=false, protective_exempt=true, reason=\"drill\"");
    // A plugin-level firewall row is `partial` (it still gates state and rules); the reason follows.
    CHECK(kill_switch_set_detail(KillSwitchScope{"firewall", "", ""}, false, "drill") ==
          "enabled=false, protective_exempt=partial, reason=\"drill\"");
    // Quote and backslash cannot close the field; tab and other controls flatten to a space.
    CHECK(kill_switch_set_detail(plain, false, "a\"b\\c\td\x01" "e") ==
          "enabled=false, reason=\"a\\\"b\\\\c d e\"");
    // A reason longer than the cap is cut at 512 bytes: the evidence line stays bounded even
    // for a caller that skipped is_valid_reason.
    const auto long_detail = kill_switch_set_detail(plain, false, std::string(2000, 'x'));
    CHECK(long_detail ==
          "enabled=false, reason=\"" + std::string(512, 'x') + "\", reason_truncated=true");
    // Exactly at the cap is whole, not truncated.
    CHECK(kill_switch_set_detail(plain, false, std::string(kMaxReasonBytes, 'x')) ==
          "enabled=false, reason=\"" + std::string(kMaxReasonBytes, 'x') + "\"");
}

TEST_CASE("kill_switch_set_detail never tears a UTF-8 sequence at the cut",
          "[server][config][killswitch]") {
    const KillSwitchScope plain{"echo", "sql", ""};
    // 511 ASCII bytes then a two-byte e-acute (C3 A9) straddling the 512-byte cut: the whole
    // character is dropped, not half of it.
    const std::string two = std::string(511, 'x') + "\xC3\xA9" + "tail";
    CHECK(kill_switch_set_detail(plain, false, two) ==
          "enabled=false, reason=\"" + std::string(511, 'x') + "\", reason_truncated=true");
    // A four-byte sequence (U+1F600) starting at byte 510 would end at 514: dropped whole.
    const std::string four = std::string(510, 'x') + "\xF0\x9F\x98\x80" + "tail";
    CHECK(kill_switch_set_detail(plain, false, four) ==
          "enabled=false, reason=\"" + std::string(510, 'x') + "\", reason_truncated=true");
    // A sequence that ENDS exactly on the cut is kept.
    const std::string fits = std::string(510, 'x') + "\xC3\xA9" + "tail";
    CHECK(kill_switch_set_detail(plain, false, fits) ==
          "enabled=false, reason=\"" + std::string(510, 'x') + "\xC3\xA9\", reason_truncated=true");
    // A three-byte sequence (U+20AC) whose lead is at byte 510 or 511 straddles the cut either way.
    const std::string three510 = std::string(510, 'x') + "\xE2\x82\xAC" + "tail";
    CHECK(kill_switch_set_detail(plain, false, three510) ==
          "enabled=false, reason=\"" + std::string(510, 'x') + "\", reason_truncated=true");
    const std::string three511 = std::string(511, 'x') + "\xE2\x82\xAC" + "tail";
    CHECK(kill_switch_set_detail(plain, false, three511) ==
          "enabled=false, reason=\"" + std::string(511, 'x') + "\", reason_truncated=true");
    // Exactly 512 bytes ending in a whole three-byte character: kept, and not marked truncated.
    const std::string whole = std::string(509, 'x') + "\xE2\x82\xAC";
    CHECK(kill_switch_set_detail(plain, false, whole) ==
          "enabled=false, reason=\"" + whole + "\"");
    // Invalid UTF-8 (a bare run of continuation bytes) never reads past the string: the cut backs
    // up to the start and the result is an empty, marked reason.
    CHECK(kill_switch_set_detail(plain, false, std::string(600, '\x80')) ==
          "enabled=false, reason=\"\", reason_truncated=true");
}
