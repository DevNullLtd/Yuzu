/**
 * test_step_up_route_inventory.cpp - the step-up policy table
 * (server/core/src/step_up_policy.hpp) against the routes the server REGISTERS.
 *
 * A mutating route nobody classified is the defect this file exists to fail on: the chokepoint
 * (step_up_gate.cpp) keys on the exact registered pattern, so a route absent from the table is
 * never evaluated and nothing else notices. Three layers, each with a different blind spot:
 *
 * L1 (compiled, exact keys). `register_every_constructible_owner()` constructs the route owners
 *    that can be built with null/empty dependencies, registers each on a `TestRouteSink`, and reads
 *    `registered_routes()`. The strings it sees are the COMPILED pattern strings, the very bytes
 *    httplib stores and reports as `Request::matched_route` and the table must equal. A source scan
 *    cannot see this: a table row typed from source can differ by one escape and never match in
 *    production while a lexical test says "covered". Blind spot: an owner registers a route only
 *    behind a non-null store (`if (store)`) shows up here only if this harness wires that store, and
 *    several owners are not constructible without a database. L1 therefore sees a SUBSET.
 * L3 (lexical, honestly). `route_inventory_scan.hpp` scans the route sources (a literal find per method name) for
 *    `sink.`/`svr.`/`web_server_->` calls (a receiver-agnostic scan further down also covers headers
 *    and every other receiver). It sees registrations no harness can construct, but only
 *    as source text (see that header for what it cannot see). It checks that every scanned
 *    mutating route has a row, that every row is accounted for by L1 or L3 (no stale row after a
 *    rename or removal), and that L1 never sees a route the scan misses (a receiver spelling the scan
 *    does not know).
 * L4 is not a test: server.cpp refuses to start when the boot sweep finds a mutating registration
 *    without a row (`step_up_unclassified_registrations`). The refusal decision is exercised here
 *    against a synthetic unclassified route and a real `HttplibRouteSink`.
 *
 * No Postgres, no sockets. A change that adds a mutating route and does not classify it fails
 * here; the fix is a row in step_up_policy.hpp, never an entry in this file.
 *
 * SHARD PLACEMENT. Nine cases read the route-source tree (the text corpus is memoised per
 * process). Six of them walk the whole tree with a linear scan (route_registration_scan.hpp; before
 * #4882 the five shared one cached pattern-engine pass, 24 s on macOS debug, and the label-pin case
 * made two, 19.7 s) and carry the `[body_cap]` tag: the five that
 * use `discover_mutating_routes` (directly or through `l3_scanned()`; one cached pass, paid by
 * whichever runs first) and the kRequired label-pin case (its own pass). The other three (the
 * post-read exemption, foreign-receiver and header scans) use plain string search over the cached
 * corpus and stay untagged. `[body_cap]` is a placement tag, not a topic: it routes the six to the
 * non-pg 'server unit tests shard D' (see tests/meson.build), which already holds the other
 * in-process route-source cases, instead of leaving them in shard B. All six move together on
 * purpose: the discovery pass is cached per process, so moving only some would just move the cost
 * to the next case in B that reads it. A new case that uses `discover_mutating_routes` should
 * carry the tag too.
 */

#include "../../../server/core/src/step_up_gate.hpp"
#include <yuzu/server/auth.hpp>
#include "../../../server/core/src/step_up_policy.hpp"
#include "route_inventory_scan.hpp"
#include "route_registration_scan.hpp"
#include "source_scan.hpp"
#include "test_route_sink.hpp"

#include "../../../server/core/src/approval_routes.hpp"
#include "../../../server/core/src/auth_routes.hpp"
#include "../../../server/core/src/ca_routes.hpp"
#include "../../../server/core/src/command_routes.hpp"
#include "../../../server/core/src/config_routes.hpp"
#include "../../../server/core/src/custom_properties_routes.hpp"
#include "../../../server/core/src/dashboard_api_routes.hpp"
#include "../../../server/core/src/dashboard_routes.hpp"
#include "../../../server/core/src/data_inventory_routes.hpp"
#include "../../../server/core/src/deployment_routes.hpp"
#include "../../../server/core/src/diagnostics_routes.hpp"
#include "../../../server/core/src/discovery_routes.hpp"
#include "../../../server/core/src/execution_routes.hpp"
#include "../../../server/core/src/file_retrieval_routes.hpp"
#include "../../../server/core/src/file_search_job_routes.hpp"
#include "../../../server/core/src/guardian_routes.hpp"
#include "../../../server/core/src/hardware_routes.hpp"
#include "../../../server/core/src/http_route_sink.hpp"
#include "../../../server/core/src/instruction_fragment_routes.hpp"
#include "../../../server/core/src/instruction_routes.hpp"
#include "../../../server/core/src/kek_routes.hpp"
#include "../../../server/core/src/mcp_disabled_routes.hpp"
#include "../../../server/core/src/mcp_server.hpp"
#include "../../../server/core/src/notification_routes.hpp"
#include "../../../server/core/src/nvd_routes.hpp"
#include "../../../server/core/src/offload_routes.hpp"
#include "../../../server/core/src/plugin_config_routes.hpp"
#include "../../../server/core/src/policy_admin_routes.hpp"
#include "../../../server/core/src/preflight_routes.hpp"
#include "../../../server/core/src/rest_api_v1.hpp"
#include "../../../server/core/src/result_set_routes.hpp"
#include "../../../server/core/src/schedule_routes.hpp"
#include "../../../server/core/src/scim_routes.hpp"
#include "../../../server/core/src/settings_routes.hpp"
#include "../../../server/core/src/sle_routes.hpp"
#include "../../../server/core/src/tag_routes.hpp"
#include "../../../server/core/src/echo_tree_routes.hpp"
#include "../../../server/core/src/webhook_routes.hpp"
#include "../../../server/core/src/workflow_routes.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <array>
#include <filesystem>
#include <map>
#include <optional>
#include <memory>
#include <set>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace yuzu::server;
namespace scan = yuzu::server::test::route_scan;

namespace {

using Key = std::pair<std::string, std::string>; // (method, pattern)

bool is_mutating(const std::string& method) {
    return method == "POST" || method == "PUT" || method == "DELETE" || method == "PATCH";
}

/// One owner's registrations on a TestRouteSink, mutating verbs only.
struct OwnerRoutes {
    std::string owner;
    std::vector<Key> routes;
    std::string error; // non-empty when registration threw (an unbound REQUIRED dependency)
};

template <class Register>
OwnerRoutes register_owner(std::string name, Register&& reg) {
    // `reg` constructs the owner and registers it; the handlers capture raw `this`/store pointers
    // and are never invoked, so the owner may be destroyed before the sink.
    yuzu::server::test::TestRouteSink sink;
    OwnerRoutes out{std::move(name), {}, {}};
    try {
        reg(sink);
    } catch (const std::exception& e) {
        out.error = e.what();
    }
    for (auto& k : sink.registered_routes())
        if (is_mutating(k.first))
            out.routes.push_back(std::move(k));
    return out;
}

/// Every route owner that can be constructed with null/empty dependencies, registered once.
/// Memoised: registration is deterministic and the owners are throwaway.
const std::vector<OwnerRoutes>& register_every_constructible_owner() {
    static const std::vector<OwnerRoutes> cached = [] {
        std::vector<OwnerRoutes> v;

        // -- Deps-struct owners: a value-initialised Deps registers its routes (handlers capture the
        //    empty functors and are never invoked here).
        v.push_back(register_owner("approval", [](auto& s) {
            approval::register_approval_routes(s, approval::Deps{});
        }));
        v.push_back(register_owner("command", [](auto& s) {
            command::register_command_routes(s, command::Deps{});
        }));
        v.push_back(register_owner("config", [](auto& s) {
            config::register_config_routes(s, config::Deps{});
        }));
        v.push_back(register_owner("custom_properties", [](auto& s) {
            custom_properties::register_custom_properties_routes(s, custom_properties::Deps{});
        }));
        v.push_back(register_owner("dashboard_api", [](auto& s) {
            dashboard_api::Deps deps;
            deps.visible_agents_json_fn = [](const std::string&) {
                return nlohmann::json::array();
            };
            register_dashboard_api_routes(s, std::move(deps));
        }));
        v.push_back(register_owner("data_inventory", [](auto& s) {
            data_inventory::register_data_inventory_routes(s, data_inventory::Deps{});
        }));
        v.push_back(register_owner("diagnostics", [](auto& s) {
            diagnostics::register_diagnostics_routes(s, diagnostics::Deps{});
        }));
        v.push_back(register_owner("execution", [](auto& s) {
            execution::register_execution_routes(s, execution::Deps{});
        }));
        v.push_back(register_owner("file_retrieval", [](auto& s) {
            yuzu::server::Deps deps;
            deps.deny_service_scoped_fn = [](const httplib::Request&, httplib::Response&,
                                             const std::string&, const std::string&,
                                             const std::string&, const std::string&) {
                return true;
            };
            register_file_retrieval_routes(s, std::move(deps));
        }));
        v.push_back(register_owner("file_search_job", [](auto& s) {
            file_search_job_routes::register_file_search_job_routes(
                s, file_search_job_routes::Deps{});
        }));
        v.push_back(register_owner("instruction_fragment", [](auto& s) {
            instruction_fragment::register_instruction_fragment_routes(
                s, instruction_fragment::Deps{});
        }));
        v.push_back(register_owner("instruction", [](auto& s) {
            instruction::register_instruction_routes(s, instruction::Deps{});
        }));
        v.push_back(register_owner("nvd", [](auto& s) {
            nvd::register_nvd_routes(s, nvd::Deps{});
        }));
        v.push_back(register_owner("plugin_config", [](auto& s) {
            plugin_config::register_plugin_config_routes(s, plugin_config::Deps{});
        }));
        v.push_back(register_owner("result_set", [](auto& s) {
            result_set::register_result_set_routes(s, result_set::Deps{});
        }));
        v.push_back(register_owner("schedule", [](auto& s) {
            schedule::register_schedule_routes(s, schedule::Deps{});
        }));
        v.push_back(register_owner("tag", [](auto& s) {
            tag::register_tag_routes(s, tag::Deps{});
        }));
        // -- Class owners: every callback `{}` and every store null. An owner that registers a
        //    route only behind a non-null store contributes less here; L3 covers the remainder.
        Config cfg{};
        cfg.https_enabled = false;
        auth::AuthManager auth_mgr{};
        std::shared_mutex oidc_mu;
        std::unique_ptr<oidc::OidcProvider> oidc_provider;
        auth::AutoApproveEngine auto_approve;

        v.push_back(register_owner("auth", [&](auto& s) {
            AuthRoutes r(cfg, auth_mgr, /*rbac_store=*/nullptr, /*api_token_store=*/nullptr,
                         /*audit_store=*/nullptr, /*mgmt_group_store=*/nullptr,
                         /*tag_store=*/nullptr, /*analytics_store=*/nullptr, oidc_mu,
                         oidc_provider);
            r.register_routes(s);
        }));
        v.push_back(register_owner("ca", [](auto& s) {
            CaRoutes r;
            r.register_routes(s, {}, {}, {}, /*ca_store=*/nullptr, /*publish_crl_fn=*/{});
        }));
        v.push_back(register_owner("dashboard", [](auto& s) {
            DashboardRoutes r;
            r.register_routes(s, {}, {}, {}, nullptr, nullptr, nullptr, nullptr, nullptr, {}, {},
                              {}, {});
        }));
        v.push_back(register_owner("deployment", [](auto& s) {
            DeploymentRoutes r;
            r.register_routes(s, {}, {}, {}, {}, {}, {}, /*preflight_store=*/nullptr,
                              /*deploy_store=*/nullptr);
        }));
        v.push_back(register_owner("discovery", [](auto& s) {
            DiscoveryRoutes r;
            r.register_routes(s, {}, {}, {}, nullptr, nullptr, nullptr, nullptr);
        }));
        v.push_back(register_owner("guardian", [](auto& s) {
            GuardianRoutes r;
            r.register_routes(s, {}, {}, {}, {}, /*store=*/nullptr, /*baseline_store=*/nullptr,
                              {}, {});
        }));
        v.push_back(register_owner("hardware", [](auto& s) {
            HardwareRoutes r;
            r.register_routes(s, HardwareRoutes::Deps{});
        }));
        v.push_back(register_owner("kek", [](auto& s) {
            KekRoutes r;
            r.register_routes(s, {}, {}, KekOps{});
        }));
        v.push_back(register_owner("notification", [](auto& s) {
            NotificationRoutes r;
            r.register_routes(s, {}, {}, {}, /*notification_store=*/nullptr);
        }));
        v.push_back(register_owner("offload", [](auto& s) {
            OffloadRoutes r;
            r.register_routes(s, {}, {}, {}, /*offload_store=*/nullptr);
        }));
        v.push_back(register_owner("policy_admin", [](auto& s) {
            PolicyAdminRoutes r;
            r.register_routes(s, {}, {}, {}, {}, /*policy_store=*/nullptr);
        }));
        v.push_back(register_owner("preflight", [](auto& s) {
            PreflightRoutes r;
            r.register_routes(s, {}, {}, {}, {}, {}, {}, {}, {}, /*run_store=*/nullptr);
        }));
        v.push_back(register_owner("rest_api_v1", [](auto& s) {
            RestApiV1 r;
            RestApiV1::AuthFn auth_fn = [](const httplib::Request&,
                                           httplib::Response&) -> std::optional<auth::Session> {
                return std::nullopt;
            };
            RestApiV1::PermFn perm_fn = [](const httplib::Request&, httplib::Response&,
                                           const std::string&, const std::string&) {
                return true;
            };
            RestApiV1::AuditFn audit_fn = [](const httplib::Request&, const std::string&,
                                             const std::string&, const std::string&,
                                             const std::string&, const std::string&) {
                return true;
            };
            r.register_routes(s, auth_fn, perm_fn, audit_fn, nullptr, nullptr, nullptr, nullptr,
                              nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
        }));
        v.push_back(register_owner("scim", [&](auto& s) {
            ScimRoutes r;
            r.register_routes(s, /*scim_store=*/nullptr, &auth_mgr, /*audit_store=*/nullptr);
        }));
        v.push_back(register_owner("settings", [&](auto& s) {
            SettingsRoutes r;
            r.register_routes(s, {}, {}, {}, {}, cfg, auth_mgr, auto_approve, nullptr, nullptr,
                              nullptr, nullptr, nullptr, nullptr, /*gateway_enabled=*/false, {},
                              {}, oidc_mu, oidc_provider);
        }));
        v.push_back(register_owner("sle", [](auto& s) {
            SleRoutes r;
            r.register_routes(s, {}, {}, {});
        }));
        v.push_back(register_owner("echo_tree", [](auto& s) {
            EchoTreeRoutes r;
            r.register_routes(s, {}, {}, {}, {}, {}, {}, {}, {}, {});
        }));
        v.push_back(register_owner("webhook", [](auto& s) {
            WebhookRoutes r;
            r.register_routes(s, {}, {}, {}, {}, /*webhook_store=*/nullptr);
        }));
        v.push_back(register_owner("workflow", [](auto& s) {
            WorkflowRoutes r;
            r.register_routes(s, WorkflowRoutes::Deps{});
        }));

        v.push_back(register_owner("mcp", [](auto& s) {
            const bool read_only_mode = false;
            const bool mcp_disabled = false;
            mcp::McpServer r;
            r.register_routes(s, {}, {}, {}, {}, nullptr, nullptr, nullptr, nullptr, nullptr,
                              nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, read_only_mode,
                              mcp_disabled);
        }));
        v.push_back(register_owner("mcp_disabled", [](auto& s) {
            mcp_disabled::register_mcp_disabled_routes(s);
        }));
        return v;
    }();
    return cached;
}

/// Every (method, pattern) the L1 harness saw, over every owner.
std::set<Key> l1_registered() {
    std::set<Key> out;
    for (const auto& o : register_every_constructible_owner())
        out.insert(o.routes.begin(), o.routes.end());
    return out;
}

/// Every mutating (method, pattern) the lexical scan found.
std::set<Key> l3_scanned() {
    std::set<Key> out;
    for (const auto& r : scan::discover_mutating_routes())
        out.emplace(r.method, r.raw_path);
    return out;
}

std::string join(const std::vector<std::string>& v) {
    std::string s;
    for (const auto& x : v)
        s += "  " + x + "\n";
    return s;
}

/// `text` with each line's `//` comment cut. A `//` inside a string or character literal (a URL)
/// is not a comment and cuts nothing. Block comments are not modelled.
std::string code_of(const std::string& text) {
    std::string out;
    std::size_t pos = 0;
    while (pos < text.size()) {
        const auto nl = text.find('\n', pos);
        const auto end = nl == std::string::npos ? text.size() : nl;
        const auto line = text.substr(pos, end - pos);
        char quote = 0; // the literal delimiter we are inside, or 0
        std::size_t cut = line.size();
        for (std::size_t i = 0; i < line.size(); ++i) {
            const char ch = line[i];
            if (quote != 0) {
                if (ch == '\\')
                    ++i; // skip the escaped character
                else if (ch == quote)
                    quote = 0;
            } else if (ch == '"' || ch == '\'') {
                quote = ch;
            } else if (ch == '/' && i + 1 < line.size() && line[i + 1] == '/') {
                cut = i;
                break;
            }
        }
        out.append(line, 0, cut);
        out += '\n';
        pos = end + 1;
    }
    return out;
}

} // namespace

// -- L1 ----------------------------------------------------------------------------------------

TEST_CASE("step-up route inventory L1: the harness registers a meaningful subset",
          "[stepup][inventory][l1]") {
    const auto& owners = register_every_constructible_owner();
    std::size_t total = 0;
    std::string per_owner;
    for (const auto& o : owners) {
        total += o.routes.size();
        per_owner += "  " + o.owner + ": " + std::to_string(o.routes.size()) + "\n";
    }
    std::string failed;
    for (const auto& o : owners) {
        if (!o.error.empty())
            failed += "  " + o.owner + ": " + o.error + "\n";
    }
    INFO("mutating registrations per owner:\n" << per_owner);
    INFO("owners whose registration threw (bind the REQUIRED dependency in the harness):\n"
         << failed);
    CHECK(failed.empty());
    // A floor that catches a wholesale collapse (an owner now gated behind a store this harness does
    // not wire registers nothing), measured with margin, not pinned to the exact count.
    CHECK(total >= 100);
    CHECK(l1_registered().size() >= 100);
}

TEST_CASE("step-up route inventory L1: every compiled mutating registration has a table row",
          "[stepup][inventory][l1]") {
    std::vector<std::string> missing;
    for (const auto& o : register_every_constructible_owner()) {
        for (const auto& [method, pattern] : o.routes) {
            if (step_up_policy_for(method, pattern) == nullptr)
                missing.push_back(o.owner + ": " + method + " " + pattern);
        }
    }
    INFO("Mutating registrations with no row in step_up_policy.hpp (add a row, with a class "
         "reason or a real class; the pattern must equal the registered string byte for byte):\n"
         << join(missing));
    CHECK(missing.empty());
}

TEST_CASE("step-up route inventory L1: each owner registers a pattern exactly once per verb",
          "[stepup][inventory][l1]") {
    // Two registrations of one (method, pattern) on one owner would make the second unreachable in
    // httplib (first match wins) and the table, keyed on the pair, could not describe both.
    for (const auto& o : register_every_constructible_owner()) {
        std::set<Key> seen;
        for (const auto& k : o.routes) {
            INFO(o.owner << ": " << k.first << " " << k.second);
            CHECK(seen.insert(k).second);
        }
    }
}

// -- L3 ----------------------------------------------------------------------------------------

TEST_CASE("step-up route inventory L3 (lexical): every scanned mutating route has a table row",
          "[stepup][inventory][l3][body_cap]") {
    std::vector<std::string> missing;
    for (const auto& r : scan::discover_mutating_routes()) {
        if (step_up_policy_for(r.method, r.raw_path) == nullptr)
            missing.push_back(r.file + ":" + std::to_string(r.line) + " " + r.method + " " +
                              r.raw_path);
    }
    INFO("Scanned mutating registrations with no row in step_up_policy.hpp:\n" << join(missing));
    CHECK(missing.empty());
}

TEST_CASE("step-up route inventory L3 (lexical): L1 never sees a route the scan misses",
          "[stepup][inventory][l3][body_cap]") {
    // The scan is the broader, lexical net. A compiled registration it cannot find means a receiver
    // spelling, a computed pattern or a helper the scan does not know about, i.e. a blind spot the
    // L3 checks above silently inherit.
    const auto scanned = l3_scanned();
    std::vector<std::string> unseen;
    for (const auto& k : l1_registered()) {
        if (!scanned.contains(k))
            unseen.push_back(k.first + " " + k.second);
    }
    INFO("Compiled mutating registrations the lexical scan does not find:\n" << join(unseen));
    CHECK(unseen.empty());
    CHECK(scanned.size() >= l1_registered().size());
}

TEST_CASE("step-up route inventory: only the redirect listener's sink opts out of the post-read "
          "stage, and the two server members take no verb call",
          "[stepup][inventory][l3][postread]") {
    // `HttplibRouteSink` fails closed when its server has no post-read stage (body cap + step-up),
    // so the ways to register an unstaged route are `StageRequirement::ExemptNoStage`, or a verb
    // call on the httplib server that skips the sink (and so the stage and the inventory). This
    // scan pins the literal `StageRequirement::ExemptNoStage` count and the six literal verb calls
    // on the receivers `web_server_->` and `redirect_server_->`, comment text excluded. It does NOT
    // see a route registered through an alias with a variable path, a `ContentReader` overload or
    // a custom-method route (a later case covers literal-path mutating registrations on any
    // receiver): those stay a review concern. Tests are not scanned: they opt out freely, and
    // that is not a production route.
    const auto count_of = [](const std::string& hay, std::string_view needle) {
        std::size_t n = 0;
        for (auto p = hay.find(needle); p != std::string::npos; p = hay.find(needle, p + 1))
            ++n;
        return n;
    };

    std::size_t exempt_total = 0;
    std::vector<std::string> exempt_in, direct;
    bool exempt_on_redirect_member = false;
    std::size_t files_checked = 0;
    const auto scan_corpus = [&](const auto& files) {
        for (const auto& [file, text] : files) {
            if (file.find("http_route_sink.hpp") != std::string::npos)
                continue; // the sink itself defines the verbs and the exemption
            ++files_checked;
            const auto code = code_of(text);
            if (const auto n = count_of(code, "StageRequirement::ExemptNoStage"); n > 0) {
                exempt_total += n;
                exempt_in.push_back(file);
                // The exemption is constructed on the redirect server member: with whitespace
                // erased, the receiver and the token are adjacent.
                std::string flat = code;
                std::erase_if(flat, [](char ch) {
                    return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
                });
                exempt_on_redirect_member =
                    count_of(flat, "*redirect_server_,StageRequirement::ExemptNoStage") == 1;
            }
            for (const char* recv : {"web_server_->", "redirect_server_->"})
                for (const char* verb : {"Get(", "Post(", "Put(", "Delete(", "Patch(", "Options("})
                    if (count_of(code, std::string(recv) + verb) > 0)
                        direct.push_back(file + " " + recv + verb);
        }
    };
    scan_corpus(scan::read_all_cpp_files(YUZU_SERVER_SRC_DIR));
    scan_corpus(scan::read_all_header_files(YUZU_SERVER_SRC_DIR));
    CHECK(files_checked > 500);
    INFO("ExemptNoStage appears in: " << join(exempt_in));
    CHECK(exempt_total == 1);
    REQUIRE(exempt_in.size() == 1);
    // Exactly server.cpp (not `mcp_server.cpp`), on the redirect server member.
    CHECK(exempt_in.front().substr(exempt_in.front().find_last_of("/\\") + 1) == "server.cpp");
    CHECK(exempt_on_redirect_member);
    INFO("Direct verb calls on a server, bypassing the sink:\n" << join(direct));
    CHECK(direct.empty());
}

TEST_CASE("step-up route inventory: the comment cut ignores a slash pair inside a literal",
          "[stepup][inventory][l3]") {
    // A URL in a string literal must not hide the rest of its line from the scan.
    CHECK(code_of("log(\"http://x\"); web_server_->Post(\"/p\", h);\n")
              .find("web_server_->Post(") != std::string::npos);
    CHECK(code_of("auto c = '\"'; web_server_->Put(\"/p\", h); // tail\n")
              .find("web_server_->Put(") != std::string::npos);
    // A real line comment is still cut, and a literal ending before it does not shield it.
    CHECK(code_of("int a = 1; // web_server_->Post(\"/p\", h);\n").find("web_server_") ==
          std::string::npos);
    CHECK(code_of("f(\"s\"); // web_server_->Post(\"/p\", h);\n").find("web_server_") ==
          std::string::npos);
}

TEST_CASE("step-up route inventory: no server source registers a route on a receiver other than "
          "the sink",
          "[stepup][inventory][l3]") {
    // Every mutating route must register through HttpRouteSink so HttplibRouteSink records it for
    // the boot sweep (and, once the sweep has passed, refuses an unclassified one). A literal
    // `Post|Put|Delete|Patch("...")` on any other receiver (`web_server_->`, an alias such as
    // `auto& http = *web_server_`, a reference parameter) would be served but never swept, and
    // would also be invisible to the L1/L3 checks above. Outbound `httplib::Client` calls share
    // the verb names but pass a variable path (`cli.Post(path, ...)`), so they are not literal
    // registrations and are not reported; if one ever is, allowlist that exact receiver in that
    // file here with the reason, never a whole file or a line number.
    const auto is_sink_receiver = [](const std::string& r) { return r == "sink"; };

    std::size_t files_checked = 0;
    std::vector<std::string> foreign;
    const auto scan_corpus = [&](const auto& files) {
        for (const auto& [file, text] : files) {
            ++files_checked;
            for (const auto& c : scan::find_literal_mutating_calls(text)) {
                if (!is_sink_receiver(c.receiver))
                    foreign.push_back(file + ":" + std::to_string(c.line) + " " + c.receiver +
                                      " ." + c.verb + "(\"...\")");
            }
        }
    };
    scan_corpus(scan::read_all_cpp_files(YUZU_SERVER_SRC_DIR));
    scan_corpus(scan::read_all_header_files(YUZU_SERVER_SRC_DIR));
    CHECK(files_checked > 500);
    INFO("Literal mutating registrations on a receiver other than `sink`:\n" << join(foreign));
    CHECK(foreign.empty());

    // The one spelling that was banned outright before this rule stays banned whatever the
    // arguments are (plain substring search: four fixed strings, no pattern engine over the tree).
    for (const auto& [file, text] : scan::read_all_cpp_files(YUZU_SERVER_SRC_DIR)) {
        for (const char* verb : {"Post", "Put", "Delete", "Patch"}) {
            INFO(file << ": web_server_->" << verb << "(");
            CHECK(text.find(std::string("web_server_->") + verb + "(") == std::string::npos);
        }
    }
}

TEST_CASE("step-up route inventory: no header carries a mutating route registration",
          "[stepup][inventory][l3]") {
    // The registration scan reads `.cpp`/`.inc`. A route registered from an inline function in a
    // header would be compiled into whichever file includes it and invisible to that scan, so no
    // header may contain a literal mutating registration at all, on any receiver. (Comments that
    // quote a call with a non-literal argument, as `schedule_routes.hpp` does, are not literal.)
    const auto& headers = scan::read_all_header_files(YUZU_SERVER_SRC_DIR);
    CHECK(headers.size() > 100);
    std::vector<std::string> found;
    for (const auto& [file, text] : headers) {
        for (const auto& c : scan::find_literal_mutating_calls(text))
            found.push_back(file + ":" + std::to_string(c.line) + " " + c.receiver + " ." +
                            c.verb + "(\"...\")");
    }
    INFO("Mutating route registrations found in headers:\n" << join(found));
    CHECK(found.empty());
}

TEST_CASE("step-up route inventory: the receiver-agnostic scan sees an aliased registration",
          "[stepup][inventory][l3]") {
    using scan::find_literal_mutating_calls;

    // What it must report: aliases, expressions, either operator, spacing, plain and raw literals.
    const std::string positives =
        "auto& http = *web_server_;\n"
        "http.Post(\"/x\", h);\n"
        "(*web_server_).Put(R\"(/y/([^/]+))\", h);\n"
        "web_server_->Delete (\n  \"/z\", h);\n"
        "svr_ptr\n  ->Patch(\"/w\", h);\n"
        "sink.Post(\"/ok\", h);\n";
    const auto hits = find_literal_mutating_calls(positives);
    REQUIRE(hits.size() == 5);
    CHECK(hits[0].receiver == "http");
    CHECK(hits[0].verb == "Post");
    CHECK(hits[0].line == 2);
    CHECK(hits[1].receiver == ")");
    CHECK(hits[1].verb == "Put");
    CHECK(hits[2].receiver == "web_server_");
    CHECK(hits[2].verb == "Delete");
    CHECK(hits[3].receiver == "svr_ptr");
    CHECK(hits[3].verb == "Patch");
    CHECK(hits[4].receiver == "sink");

    // What it must not report: a client call with a variable path, a read verb, a longer name.
    CHECK(find_literal_mutating_calls("auto r = cli.Post(path, headers, body, \"text/plain\");\n"
                                      "sink.Get(\"/g\", h);\n"
                                      "x.Postfix(\"/n\");\n"
                                      "x.RePost(\"/n\");\n")
              .empty());
}

// -- stale rows and exemption classes ----------------------------------------------------------

TEST_CASE("step-up route inventory: every table row names a route that is registered",
          "[stepup][inventory][l3][body_cap]") {
    // A rename or removal that leaves its row behind would leave a dead row, and a row at the OLD
    // pattern is exactly what lets the renamed route go unclassified in a table nobody re-reads.
    std::set<Key> registered = l1_registered();
    for (const auto& k : l3_scanned())
        registered.insert(k);
    std::vector<std::string> stale;
    for (const auto& e : kStepUpPolicy) {
        if (!registered.contains({std::string(e.method), std::string(e.pattern)}))
            stale.push_back(std::string(e.method) + " " + std::string(e.pattern));
    }
    INFO("Table rows that no registration matches (remove or re-key them):\n" << join(stale));
    CHECK(stale.empty());
}

TEST_CASE("step-up route inventory: each exemption class holds only registered, ungated routes",
          "[stepup][inventory][body_cap]") {
    std::set<Key> registered = l1_registered();
    for (const auto& k : l3_scanned())
        registered.insert(k);

    // One section per DISTINCT reason, generated from the table, so a class that loses its last
    // route (or gains a route that is registered nowhere) fails by name.
    std::map<std::string_view, std::vector<const StepUpPolicyEntry*>> by_reason;
    for (const auto& e : kStepUpPolicy) {
        if (e.cls == StepUpClass::kExempt)
            by_reason[e.reason].push_back(&e);
    }
    REQUIRE_FALSE(by_reason.empty());
    for (const auto& [reason, rows] : by_reason) {
        DYNAMIC_SECTION("exempt class: " << reason) {
            CHECK_FALSE(rows.empty());
            for (const auto* e : rows) {
                INFO(std::string(e->method) << " " << std::string(e->pattern));
                CHECK(registered.contains({std::string(e->method), std::string(e->pattern)}));
                CHECK(e->action_label.empty()); // an exempt row is never audited as a refusal
                CHECK(e->cls == StepUpClass::kExempt);
            }
        }
    }
}

TEST_CASE("step-up route inventory: every kRequired row is registered (its handler gate is real)",
          "[stepup][inventory][body_cap]") {
    std::set<Key> registered = l1_registered();
    for (const auto& k : l3_scanned())
        registered.insert(k);
    for (const auto& e : kStepUpPolicy) {
        if (e.cls != StepUpClass::kRequired && e.cls != StepUpClass::kOwnGate &&
            e.cls != StepUpClass::kFactorCredential)
            continue;
        INFO(std::string(e.method) << " " << std::string(e.pattern));
        CHECK(registered.contains({std::string(e.method), std::string(e.pattern)}));
    }
}

// -- Label pinning (lexical) -------------------------------------------------------------------

// The chokepoint arms a pass stash that the handler's own `step_up_fn(...)` call consumes only
// when the request address AND the action label both match. A label that drifted between the
// table row and the call site is not a compile error: the stash goes unconsumed, the handler
// re-reads the store, and the call reports a skipped pre-pass on every request. This test is
// LEXICAL: it reads source text, so it sees only calls whose last argument is a string literal
// and whose leading arguments are spelled `req, res, *session` (every call today). The
// shape-guard below fails by file and line for any `step_up_fn(req` call whose arguments it cannot
// read, rather than passing over it. A call spelled so that it is not recognised as one at all
// (`step_up_fn (req`, a first argument that is not `req`) is not seen by this scan.
TEST_CASE("step-up route inventory (lexical): kRequired labels equal the in-handler step_up_fn labels",
          "[stepup][inventory][label_pin][body_cap]") {
    namespace linear = ::yuzu::test::route_scan;
    namespace text_scan = ::yuzu::test::source_scan;

    std::map<std::string, std::vector<std::string>> handler_labels; // label -> "file:line" sites
    std::vector<std::string> unreadable;
    for (const auto& [file, text] : scan::read_all_cpp_files(std::filesystem::path(YUZU_SERVER_SRC_DIR))) {
        for (const auto& call : linear::find_step_up_calls(text)) {
            const std::string site = file + ":" + std::to_string(text_scan::line_of(text, call.pos));
            if (call.readable)
                handler_labels[call.label].push_back(site);
            else
                unreadable.push_back(site);
        }
    }

    std::map<std::string, int>
        table_labels; // label -> kRequired / kFactorCredential rows carrying it
    for (const auto& e : kStepUpPolicy) {
        if (e.cls == StepUpClass::kRequired || e.cls == StepUpClass::kFactorCredential)
            ++table_labels[std::string(e.action_label)];
    }
    REQUIRE_FALSE(table_labels.empty());

    std::vector<std::string> shared, table_only, handler_only;
    for (const auto& [label, rows] : table_labels) {
        if (rows != 1)
            shared.push_back(label);
        if (!handler_labels.contains(label))
            table_only.push_back(label);
    }
    for (const auto& [label, sites] : handler_labels) {
        if (!table_labels.contains(label))
            handler_only.push_back(label + "  (" + sites.front() + ")");
    }
    INFO("step_up_fn calls this scan cannot read (non-literal label or a different argument shape):\n"
         << join(unreadable));
    CHECK(unreadable.empty());
    INFO("kRequired labels carried by more than one row:\n" << join(shared));
    CHECK(shared.empty());
    INFO("kRequired labels no handler passes to step_up_fn (the table drifted from the handler):\n"
         << join(table_only));
    CHECK(table_only.empty());
    INFO("step_up_fn labels with no kRequired row (the handler drifted from the table):\n"
         << join(handler_only));
    CHECK(handler_only.empty());
}

// -- Factor-credential coverage (lexical) -----------------------------------------------------

// The only code that may regenerate an account's recovery codes or clear its second factor on a
// request's behalf is a handler registered on one of the two `kFactorCredential` rows: those are
// the rows the chokepoint evaluates with the approver window, no hatch, the local-session-only rule
// and the admitted-generation carry. A third caller (a new route, a refactored helper) would
// mutate a factor under a weaker gate, so it fails here until it is a kFactorCredential row too.
// Since #6079 PR 2c the Settings disable clears the factor through `AuthManager::commit_mfa_disable`
// (the one-transaction `MfaDisableOwner`), so that is the call matched for it; the AuthDB clears
// (`mfa_disable_report` and `mfa_disable`) have NO production caller outside auth_db.cpp any more,
// and are listed so one that reappears fails here. `--mfa-reset` (main.cpp) is break-glass with no
// session: it drives the owner directly, which this member-call scan cannot see, so the companion
// test below pins which files may include the owner's header at all. LEXICAL: a call spelled
// `->name(` or `.name(` outside auth_db.cpp.
TEST_CASE("step-up route inventory (lexical): only the two kFactorCredential handlers mutate a "
          "second factor",
          "[stepup][inventory][factor_credential]") {
    namespace text_scan = ::yuzu::test::source_scan;
    namespace linear = ::yuzu::test::route_scan;
    constexpr std::array<std::string_view, 4> kMutations{"mfa_regenerate_recovery_codes",
                                                         "commit_mfa_disable", "mfa_disable_report",
                                                         "mfa_disable"};

    // A call spelled `->name(` or `.name(`, spaces allowed on either side of the name; true when
    // `name` starts at `at` in `text`.
    const auto is_member_call = [](std::string_view text, std::size_t at, std::string_view name) {
        std::size_t before = at;
        while (before > 0 && linear::is_space(text[before - 1]))
            --before;
        const bool member = (before >= 1 && text[before - 1] == '.') ||
                            (before >= 2 && text[before - 1] == '>' && text[before - 2] == '-');
        std::size_t after = at + name.size();
        while (after < text.size() && linear::is_space(text[after]))
            ++after;
        return member && after < text.size() && text[after] == '(';
    };

    std::vector<std::string> not_a_factor_credential_row;
    std::vector<std::string> callers;
    for (const auto& [file, text] :
         scan::read_all_cpp_files(std::filesystem::path(YUZU_SERVER_SRC_DIR))) {
        if (file == "auth_db.cpp" || file.ends_with("/auth_db.cpp"))
            continue;
        const auto registrations = linear::find_route_registrations(text, linear::kMutatingMethods);
        for (const std::string_view name : kMutations) {
            for (std::size_t pos = text.find(name); pos != std::string::npos;
                 pos = text.find(name, pos + 1)) {
                if (!is_member_call(text, pos, name))
                    continue;
                const std::string where = file + ":" +
                                          std::to_string(text_scan::line_of(text, pos)) + " " +
                                          std::string(name);
                callers.push_back(where);
                // The route this call sits in: the nearest registration before it.
                std::string pattern;
                for (const auto& r : registrations) {
                    if (r.pos < pos)
                        pattern = r.raw_path;
                }
                const auto* row = pattern.empty() ? nullptr : step_up_policy_for("POST", pattern);
                if (row == nullptr || row->cls != StepUpClass::kFactorCredential)
                    not_a_factor_credential_row.push_back(where + " (route '" + pattern + "')");
            }
        }
    }
    INFO("calls found:\n" << join(callers));
    // The recovery-code regeneration and the owner-backed disable are each called exactly once
    // (the AuthDB clears are not called at all), so the scan cannot pass vacuously.
    CHECK(callers.size() == 2);
    int regenerate = 0, disable = 0;
    for (const auto& c : callers) {
        if (c.ends_with(" mfa_regenerate_recovery_codes"))
            ++regenerate;
        if (c.ends_with(" commit_mfa_disable"))
            ++disable;
    }
    CHECK(regenerate == 1);
    CHECK(disable == 1);
    INFO("mutation call sites that are not inside a kFactorCredential handler:\n"
         << join(not_a_factor_credential_row));
    CHECK(not_a_factor_credential_row.empty());
}

// Every path that clears a second factor is accounted for (#6079 PR 2c). `MfaDisableOwner` is the
// only code that clears one for the Settings disable and the break-glass CLI, and a class cannot be
// used without its header: the files that include it are the owner itself, the manager that
// delegates to it, the wiring in server.cpp, the Settings disable handler and the `--mfa-reset`
// one-shot. A new includer is a new factor-clearing path and fails here until it is reviewed and
// added, with its own gate, to this list.
TEST_CASE("step-up route inventory (lexical): only the reviewed files include MfaDisableOwner",
          "[stepup][inventory][factor_credential]") {
    const std::set<std::string> allowed{"mfa_disable_owner.cpp", "mfa_disable_owner.hpp", "auth.cpp",
                                        "server.cpp",            "settings_routes.cpp",    "main.cpp"};
    const std::filesystem::path dir(YUZU_SERVER_SRC_DIR);
    std::set<std::string> found;
    std::vector<std::string> unexpected;
    const auto scan_files = [&](const std::vector<std::pair<std::string, std::string>>& files) {
        for (const auto& [file, text] : files) {
            if (text.find("#include \"mfa_disable_owner.hpp\"") == std::string::npos)
                continue;
            found.insert(file);
            if (!allowed.contains(file))
                unexpected.push_back(file);
        }
    };
    scan_files(scan::read_all_cpp_files(dir));
    scan_files(scan::read_all_header_files(dir));
    INFO("files including mfa_disable_owner.hpp that are not on the reviewed list:\n"
         << join(unexpected));
    CHECK(unexpected.empty());
    // The scan cannot pass vacuously: the break-glass CLI and the Settings handler both include it.
    CHECK(found.contains("main.cpp"));
    CHECK(found.contains("settings_routes.cpp"));
}

// Who may HOLD an `MfaDisableOwner` and who may call `commit` on one (#6079 PR 2c). The include
// test above bounds which files can name the class; this one bounds what they do with it:
//  - the `mfa_disable_owner_` member (a borrowed pointer in `AuthManager`, whose declaration is in
//    include/yuzu/server/auth.hpp and so outside this scan; a `unique_ptr` in `ServerImpl`) is
//    spelled only in auth.cpp and server.cpp, and server.cpp only constructs, injects and resets
//    it;
//  - a `commit(` member call on a receiver whose name contains "owner" appears only in auth.cpp
//    (`AuthManager::commit_mfa_disable`, and the sibling `commit_password_change`) and main.cpp
//    (the `--mfa-reset` one-shot, which has no session). In particular settings_routes.cpp, which
//    includes the owner's header for the request and result types, must never call it: the route
//    reaches the owner only through `AuthManager::commit_mfa_disable`, so the cache work that
//    follows the commit cannot be skipped.
// Comments are stripped first, so a commented-out call neither satisfies nor trips the scan.
//
// LEXICAL LIMITS, stated plainly: the scan reads server/core/src only (a call from
// server/core/include is not seen); the include spelling is matched as the substring
// `mfa_disable_owner.hpp` on an `#include` line, which covers a quoted, angle-bracket or relative
// spelling but not an include reached transitively through another header; the allow-lists are
// FILE-granular, by basename (a second file with an allowed basename in another directory would be
// admitted, and an unallowed call inside an allowed file is not seen); a receiver that does not
// contain "owner" in its name (an alias, a reference named otherwise) is not seen. It is a
// tripwire that makes a NEW caller a reviewed decision, not a proof that none exists.
TEST_CASE("step-up route inventory (lexical): only the reviewed files hold or call an "
          "MfaDisableOwner",
          "[stepup][inventory][factor_credential]") {
    namespace text_scan = ::yuzu::test::source_scan;
    const std::set<std::string> include_allowed{"mfa_disable_owner.cpp", "mfa_disable_owner.hpp",
                                                "auth.cpp",              "server.cpp",
                                                "settings_routes.cpp",   "main.cpp"};
    const std::set<std::string> member_allowed{"auth.cpp", "server.cpp"};
    const std::set<std::string> commit_allowed{"auth.cpp", "main.cpp"};

    const auto is_ident = [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
               c == '_';
    };

    std::set<std::string> include_files, member_files, commit_files;
    std::vector<std::string> unexpected;
    const auto scan_files = [&](const std::vector<std::pair<std::string, std::string>>& files) {
        for (const auto& [file, raw] : files) {
            const std::string text = text_scan::strip_comments(raw);

            // 1. Any #include line naming the owner header, whatever the spelling.
            for (std::size_t at = text.find("mfa_disable_owner.hpp"); at != std::string::npos;
                 at = text.find("mfa_disable_owner.hpp", at + 1)) {
                const std::size_t bol = text.rfind('\n', at);
                const std::string_view line(text.data() + (bol == std::string::npos ? 0 : bol + 1),
                                            at - (bol == std::string::npos ? 0 : bol + 1));
                if (line.find("#include") == std::string_view::npos)
                    continue;
                include_files.insert(file);
                if (!include_allowed.contains(file))
                    unexpected.push_back(file + ": includes mfa_disable_owner.hpp");
                break;
            }

            // 2. The `mfa_disable_owner_` member as a whole identifier.
            for (std::size_t at = text.find("mfa_disable_owner_"); at != std::string::npos;
                 at = text.find("mfa_disable_owner_", at + 1)) {
                const std::size_t end = at + std::string_view("mfa_disable_owner_").size();
                if ((at > 0 && is_ident(text[at - 1])) || (end < text.size() && is_ident(text[end])))
                    continue;
                member_files.insert(file);
                if (!member_allowed.contains(file))
                    unexpected.push_back(file + ":" + std::to_string(text_scan::line_of(text, at)) +
                                         ": uses the mfa_disable_owner_ member");
                break;
            }

            // 3. A `commit(` member call whose receiver identifier contains "owner".
            for (std::size_t at = text.find("commit"); at != std::string::npos;
                 at = text.find("commit", at + 1)) {
                if (at > 0 && is_ident(text[at - 1]))
                    continue; // part of a longer name (`precommit`, `try_commit`)
                std::size_t after = at + std::string_view("commit").size();
                while (after < text.size() && (text[after] == ' ' || text[after] == '\t'))
                    ++after;
                if (after >= text.size() || text[after] != '(')
                    continue;
                std::size_t before = at;
                while (before > 0 && (text[before - 1] == ' ' || text[before - 1] == '\t'))
                    --before;
                std::size_t recv_end = std::string::npos;
                if (before >= 1 && text[before - 1] == '.')
                    recv_end = before - 1;
                else if (before >= 2 && text[before - 1] == '>' && text[before - 2] == '-')
                    recv_end = before - 2;
                if (recv_end == std::string::npos)
                    continue;
                std::size_t recv_start = recv_end;
                while (recv_start > 0 && is_ident(text[recv_start - 1]))
                    --recv_start;
                const std::string receiver = text.substr(recv_start, recv_end - recv_start);
                if (receiver.find("owner") == std::string::npos)
                    continue;
                commit_files.insert(file);
                if (!commit_allowed.contains(file))
                    unexpected.push_back(file + ":" + std::to_string(text_scan::line_of(text, at)) +
                                         ": " + receiver + ".commit(");
            }
        }
    };
    const std::filesystem::path dir(YUZU_SERVER_SRC_DIR);
    scan_files(scan::read_all_cpp_files(dir));
    scan_files(scan::read_all_header_files(dir));

    INFO("owner holders/callers outside the reviewed lists:\n" << join(unexpected));
    CHECK(unexpected.empty());
    // The scan cannot pass vacuously: every reviewed site below is present today.
    CHECK(include_files.contains("main.cpp"));
    CHECK(include_files.contains("settings_routes.cpp"));
    CHECK(member_files.contains("auth.cpp"));
    CHECK(member_files.contains("server.cpp"));
    CHECK(commit_files.contains("auth.cpp"));
    CHECK(commit_files.contains("main.cpp"));
    // And the Settings route never commits the owner itself (it goes through AuthManager).
    CHECK_FALSE(commit_files.contains("settings_routes.cpp"));
}

// -- L4: the boot sweep's refusal decision -----------------------------------------------------

TEST_CASE("step-up boot sweep: a synthetic unclassified mutating route is named and refuses the boot",
          "[stepup][inventory][boot]") {
    httplib::Server svr; // never listens: no port, no thread (#438)
    RouteInventory::instance().forget(&svr);
    HttplibRouteSink sink(svr, yuzu::server::StageRequirement::ExemptNoStage);
    const httplib::Server::Handler noop = [](const httplib::Request&, httplib::Response&) {};

    SECTION("a classified route and read-only verbs pass") {
        sink.Post("/api/v1/tokens", noop);                    // kRequired
        sink.Post("/login", noop);                            // kExempt
        sink.Get("/yuzu_test_read_only_unclassified", noop);  // not a table verb
        sink.Options("/yuzu_test_options_unclassified", noop);
        CHECK(step_up_unclassified_registrations(&svr).empty());
    }
    SECTION("an unclassified POST, PUT, DELETE and PATCH are each reported with their verb") {
        sink.Post("/yuzu_test_unclassified", noop);
        sink.Put("/yuzu_test_unclassified", noop);
        sink.Delete("/yuzu_test_unclassified", noop);
        sink.Patch("/yuzu_test_unclassified", noop);
        sink.Post("/api/v1/tokens", noop);
        const auto missing = step_up_unclassified_registrations(&svr);
        REQUIRE(missing.size() == 4);
        const std::set<std::string> got(missing.begin(), missing.end());
        CHECK(got.contains("POST /yuzu_test_unclassified"));
        CHECK(got.contains("PUT /yuzu_test_unclassified"));
        CHECK(got.contains("DELETE /yuzu_test_unclassified"));
        CHECK(got.contains("PATCH /yuzu_test_unclassified"));
    }
    SECTION("a classified pattern under the wrong verb is unclassified") {
        sink.Put("/api/v1/tokens", noop); // only POST is registered in the table
        const auto missing = step_up_unclassified_registrations(&svr);
        REQUIRE(missing.size() == 1);
        CHECK(missing[0] == "PUT /api/v1/tokens");
    }
    SECTION("another server's registrations are not this server's") {
        httplib::Server other;
        RouteInventory::instance().forget(&other);
        HttplibRouteSink other_sink(other, yuzu::server::StageRequirement::ExemptNoStage);
        other_sink.Post("/yuzu_test_on_the_other_server", noop);
        CHECK(step_up_unclassified_registrations(&svr).empty());
        CHECK(step_up_unclassified_registrations(&other).size() == 1);
        RouteInventory::instance().forget(&other);
    }
    SECTION("the pure overload reports exactly what it is given") {
        const std::vector<RouteInventory::Route> routes = {
            {"POST", "/api/v1/tokens"}, {"POST", "/yuzu_test_pure_unclassified"}, {"GET", "/x"}};
        const auto missing = step_up_unclassified_registrations(routes);
        REQUIRE(missing.size() == 1);
        CHECK(missing[0] == "POST /yuzu_test_pure_unclassified");
    }
    RouteInventory::instance().forget(&svr);
}
