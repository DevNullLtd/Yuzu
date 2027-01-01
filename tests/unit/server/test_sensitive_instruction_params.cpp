/**
 * test_sensitive_instruction_params.cpp — the pure redaction/rejection rule
 * that closes PR3136's review blocker: `content_dist.upload_file`'s one-time
 * `grant_secret` bearer credential was being persisted in cleartext into
 * `executions.parameter_values` (workflow_routes.cpp, mcp_server.cpp,
 * rest_api_v1.cpp's result-set producer) and readable by any principal
 * holding the broadly-granted `Execution:Read` permission — a direct
 * violation of docs/adr/3004-artifact-blob-storage.md's promise that the raw
 * secret "never appears in a log line, an audit detail field, or a second
 * database column."
 *
 * Two distinct fixes, because the two families of caller have different
 * shapes (see sensitive_instruction_params.hpp's file header for why):
 * one-shot dispatch paths REDACT the persisted copy while still dispatching
 * with the raw in-memory map; schedules REFUSE to persist at all, since a
 * schedule's parameter_values is the sole record re-dispatched on every
 * future occurrence.
 */

#include "sensitive_instruction_params.hpp"

#include <catch2/catch_test_macros.hpp>

using namespace yuzu::server;

TEST_CASE("redact_sensitive_instruction_params strips grant_secret and grant_id",
         "[server][sensitive_params]") {
    std::unordered_map<std::string, std::string> params{
        {"grant_secret", "deadbeef"}, {"grant_id", "abc123"}, {"path", "/tmp/file.bin"}};
    auto redacted = redact_sensitive_instruction_params(params);
    CHECK(redacted.count("grant_secret") == 0);
    CHECK(redacted.count("grant_id") == 0);
    REQUIRE(redacted.count("path") == 1);
    CHECK(redacted.at("path") == "/tmp/file.bin");
}

TEST_CASE("client_secret (the shipped Entra directory-sync parameter) is classified like the "
          "grant keys: redacted from a persisted copy and refused in a schedule",
          "[server][sensitive_params]") {
    std::unordered_map<std::string, std::string> params{{"tenant_id", "t"},
                                                         {"client_id", "c"},
                                                         {"client_secret", "s3cret"}};
    auto redacted = redact_sensitive_instruction_params(params);
    CHECK(redacted.count("client_secret") == 0);
    CHECK(redacted.count("tenant_id") == 1);
    CHECK(redacted.count("client_id") == 1);
    CHECK(is_redacted_instruction_param_key("client_secret"));
    CHECK_FALSE(is_redacted_instruction_param_key("oidc_client_secret")); // exact keys only
    const std::string entra_schedule_params = R"({"tenant_id":"t","client_secret":"s3cret"})";
    CHECK(schedule_params_contain_sensitive_key(entra_schedule_params));
}

TEST_CASE("redact_sensitive_instruction_params is a no-op when no sensitive key is present",
         "[server][sensitive_params]") {
    std::unordered_map<std::string, std::string> params{{"path", "/tmp/file.bin"},
                                                         {"max_size_mb", "100"}};
    auto redacted = redact_sensitive_instruction_params(params);
    CHECK(redacted.size() == 2);
    CHECK(redacted.at("path") == "/tmp/file.bin");
    CHECK(redacted.at("max_size_mb") == "100");
}

TEST_CASE("redact_sensitive_instruction_params on an empty map returns empty",
         "[server][sensitive_params]") {
    std::unordered_map<std::string, std::string> params;
    CHECK(redact_sensitive_instruction_params(params).empty());
}

TEST_CASE("is_redacted_instruction_param_key recognizes exactly the closed set",
         "[server][sensitive_params]") {
    CHECK(is_redacted_instruction_param_key("grant_secret"));
    CHECK(is_redacted_instruction_param_key("grant_id"));
    CHECK_FALSE(is_redacted_instruction_param_key("path"));
    CHECK_FALSE(is_redacted_instruction_param_key("Grant_Secret")); // case-sensitive
    CHECK_FALSE(is_redacted_instruction_param_key(""));
}

TEST_CASE("schedule_params_contain_sensitive_key detects grant_secret in a canonical object",
         "[server][sensitive_params]") {
    CHECK(schedule_params_contain_sensitive_key(R"({"grant_secret":"deadbeef"})"));
    CHECK(schedule_params_contain_sensitive_key(R"({"path":"/x","grant_id":"abc"})"));
}

TEST_CASE("schedule_params_contain_sensitive_key is false for ordinary params",
         "[server][sensitive_params]") {
    CHECK_FALSE(schedule_params_contain_sensitive_key(R"({"path":"/x","max_size_mb":"100"})"));
    CHECK_FALSE(schedule_params_contain_sensitive_key("{}"));
}

TEST_CASE("schedule_params_contain_sensitive_key fails closed-to-false on malformed/non-object "
         "input (a separate validator's job to reject)",
         "[server][sensitive_params]") {
    CHECK_FALSE(schedule_params_contain_sensitive_key("not json"));
    CHECK_FALSE(schedule_params_contain_sensitive_key("[1,2,3]"));
    CHECK_FALSE(schedule_params_contain_sensitive_key(""));
}

// ── WP06 F12: approval-ticket subject redaction ──────────────────────────

TEST_CASE("redact_tool_args_for_ticket replaces every secret-bearing value at any depth",
          "[server][sensitive_params]") {
    const std::string kSecret = "yuzu_test_sentinel_secret_value";
    auto args = nlohmann::json::parse(R"({
        "secret": ")" + kSecret + R"(",
        "name": "keep-me",
        "params": {"grant_secret": ")" + kSecret + R"(", "client_secret": ")" + kSecret + R"(", "path": "/x"},
        "steps": [{"params": {"x": 1}}, {"params": {"grant_id": ")" + kSecret + R"("}},
                  [{"deep": {"secret": ")" + kSecret + R"("}}]]
    })");
    auto out = redact_tool_args_for_ticket(args);
    REQUIRE(out.has_value());
    const std::string dumped = out->dump();
    CHECK(dumped.find(kSecret) == std::string::npos);
    CHECK(dumped.find("keep-me") != std::string::npos);
    CHECK(dumped.find("/x") != std::string::npos);
    CHECK((*out)["secret"].get<std::string>().starts_with("<redacted:sha256:"));
    // Deterministic, and the input is untouched (taken by value).
    CHECK(redact_tool_args_for_ticket(args)->dump() == dumped);
    CHECK(args["secret"] == kSecret);
}

TEST_CASE("key matching is exact and lower-case: other spellings are NOT redacted (recorded "
          "residual, widening is a security decision)",
          "[server][sensitive_params]") {
    // The header's KEY-SPELLING RESIDUAL. If this test goes red, the matcher was widened: record
    // that decision in the header and the ledger, do not just update the expectation.
    for (std::string_view k : {"Secret", "SECRET", "clientSecret", "client-secret", "Client_Secret",
                               "grantSecret", "GRANT_ID", "password", "token", "my_grant_secret",
                               "grant_secret_x", " grant_secret", "grant_secret "}) {
        CAPTURE(k);
        CHECK_FALSE(is_redacted_instruction_param_key(k));
        CHECK_FALSE(is_redacted_tool_arg_key(k));
    }
    const std::string kValue = "yuzu_test_sentinel_other_spelling";
    nlohmann::json args = {{"clientSecret", kValue}, {"Secret", kValue}, {"password", kValue}};
    auto out = redact_tool_args_for_ticket(args);
    REQUIRE(out.has_value());
    CHECK(out->dump().find(kValue) != std::string::npos);
    // The listed spellings still redact.
    CHECK(is_redacted_tool_arg_key("secret"));
    CHECK(is_redacted_instruction_param_key("client_secret"));
}

TEST_CASE("redact_tool_args_for_ticket binds the secret: a different value gives a different "
          "subject, the same value the same",
          "[server][sensitive_params]") {
    nlohmann::json a = {{"secret", "one"}}, b = {{"secret", "two"}}, c = {{"secret", "one"}};
    CHECK(redact_tool_args_for_ticket(a)->dump() != redact_tool_args_for_ticket(b)->dump());
    CHECK(redact_tool_args_for_ticket(a)->dump() == redact_tool_args_for_ticket(c)->dump());
    // Non-string secret values are redacted too.
    nlohmann::json n = {{"secret", {{"k", "sentinel_obj"}}}};
    CHECK(redact_tool_args_for_ticket(n)->dump().find("sentinel_obj") == std::string::npos);
}

TEST_CASE("redact_tool_args_for_ticket fails closed past the depth bound",
          "[server][sensitive_params]") {
    nlohmann::json deep = "leaf";
    for (int i = 0; i < kTicketRedactMaxDepth + 5; ++i)
        deep = nlohmann::json{{"k", deep}};
    CHECK_FALSE(redact_tool_args_for_ticket(deep).has_value());
}

TEST_CASE("redact_tool_args_for_ticket reports over-depth as a caller fault, and pins the "
          "documented residual: a secret inside a string VALUE is not parsed",
          "[server][sensitive_params]") {
    nlohmann::json deep = "leaf";
    for (int i = 0; i < kTicketRedactMaxDepth + 5; ++i)
        deep = nlohmann::json{{"k", deep}};
    bool over = false;
    CHECK_FALSE(redact_tool_args_for_ticket(deep, &over).has_value());
    CHECK(over);

    // Residual (documented in the header): text embedded in a string value is not interpreted.
    nlohmann::json embedded = {{"features_json", R"({"secret":"yuzu_test_embedded"})"}};
    auto out = redact_tool_args_for_ticket(embedded);
    REQUIRE(out.has_value());
    CHECK(out->dump().find("yuzu_test_embedded") != std::string::npos);
}

TEST_CASE("redact_tool_args_for_ticket: the string \"5\" and the number 5 bind different markers; "
          "invalid UTF-8 in a secret does not throw",
          "[server][sensitive_params]") {
    nlohmann::json as_string = {{"secret", "5"}}, as_number = {{"secret", 5}},
                   as_string2 = {{"secret", "5"}};
    CHECK(redact_tool_args_for_ticket(as_string)->dump() !=
          redact_tool_args_for_ticket(as_number)->dump());
    CHECK(redact_tool_args_for_ticket(as_string)->dump() ==
          redact_tool_args_for_ticket(as_string2)->dump());
    // A non-string secret holding an invalid-UTF-8 string: dump() must not raise type_error 316.
    nlohmann::json bad = {{"secret", {{"k", std::string("\xff\xfe bad")}}}};
    CHECK_NOTHROW(redact_tool_args_for_ticket(bad));
}

TEST_CASE("redact_tool_args_for_ticket: a url's userinfo never reaches the ticket subject, the rest "
          "of the url stays and a different userinfo binds a different subject (WP06 F12)",
          "[server][sensitive_params]") {
    const std::string kCred = "yuzu_test_user:yuzu_test_pw";
    nlohmann::json a = {{"crl_urls", nlohmann::json::array({{{"url", "https://" + kCred + "@crl.example.test:8443/a.crl?x=1"}}})}};
    nlohmann::json b = {{"crl_urls", nlohmann::json::array({{{"url", "https://other:cred@crl.example.test:8443/a.crl?x=1"}}})}};
    auto ra = redact_tool_args_for_ticket(a);
    auto rb = redact_tool_args_for_ticket(b);
    REQUIRE(ra.has_value());
    REQUIRE(rb.has_value());
    const std::string da = ra->dump();
    CHECK(da.find("yuzu_test_pw") == std::string::npos);
    CHECK(da.find("yuzu_test_user") == std::string::npos);
    CHECK(da.find("@crl.example.test:8443/a.crl?x=1") != std::string::npos); // the rest stays readable
    CHECK(da.find("<redacted:sha256:") != std::string::npos);
    CHECK(da != rb->dump());
    // A url without userinfo (including an '@' in its path or query) is untouched.
    nlohmann::json plain = {{"url", "https://crl.example.test/a@b?c=d@e"}};
    CHECK(redact_tool_args_for_ticket(plain)->dump() == plain.dump());
}

// ── Unretained keys: an agent-issued resume token is not a secret, and is never kept ─────────────

TEST_CASE("redact_sensitive_instruction_params drops the resume token and keeps the request itself",
          "[server][sensitive_params]") {
    std::unordered_map<std::string, std::string> params{{"root", "/data"},
                                                         {"pattern", "*.bin"},
                                                         {"kinds", "file"},
                                                         {"cursor", "fsv1.sealed-token"}};
    auto kept = redact_sensitive_instruction_params(params);
    CHECK(kept.count("cursor") == 0);
    REQUIRE(kept.count("root") == 1);
    CHECK(kept.at("root") == "/data");
    CHECK(kept.at("pattern") == "*.bin");
    CHECK(kept.at("kinds") == "file");
    // The live dispatch still uses the raw map: the helper takes a copy and never touches the caller's.
    CHECK(params.count("cursor") == 1);
}

// The approval subject never holds a resume token, whatever shape carries it (`approvals.scope_expression`
// is returned by every approvals read). Each shape below is one of the three ways a `cursor` reaches
// an approval-bound call: a direct `execute_instruction`, a bundle step and a definition run.
TEST_CASE("redact_tool_args_for_ticket erases the resume token from a direct execute_instruction call",
          "[server][sensitive_params]") {
    const nlohmann::json first = {{"plugin", "certificates"},
                                  {"action", "discover"},
                                  {"params", {{"sources", "windows_store"}, {"cursor", "cv1.sealed-token-a"}}}};
    nlohmann::json second = first;
    second["params"]["cursor"] = "cv1.sealed-token-b";
    nlohmann::json none = first;
    none["params"].erase("cursor");
    const auto a = redact_tool_args_for_ticket(first);
    REQUIRE(a.has_value());
    CHECK(a->dump().find("sealed-token") == std::string::npos);
    CHECK(a->dump().find("cursor") == std::string::npos);
    CHECK(a->at("params").at("sources") == "windows_store"); // the rest of the request is kept
    CHECK(a->dump() == redact_tool_args_for_ticket(second)->dump()); // every slice binds one subject
    CHECK(a->dump() == redact_tool_args_for_ticket(none)->dump());
}

TEST_CASE("redact_tool_args_for_ticket erases the resume token from a bundle step",
          "[server][sensitive_params]") {
    const nlohmann::json bundle = {
        {"steps",
         nlohmann::json::array({{{"plugin", "certificates"},
                                 {"action", "discover"},
                                 {"params", {{"cursor", "cv1.sealed-token-step"}, {"where", "x509.key.bits lt 2048"}}}},
                                {{"plugin", "files"},
                                 {"action", "search"},
                                 {"params", {{"root", "/data"}, {"cursor", "fsv1.sealed-token-step"}}}}})}};
    const auto out = redact_tool_args_for_ticket(bundle);
    REQUIRE(out.has_value());
    CHECK(out->dump().find("sealed-token") == std::string::npos);
    CHECK(out->dump().find("cursor") == std::string::npos);
    CHECK(out->at("steps").at(0).at("params").at("where") == "x509.key.bits lt 2048");
    CHECK(out->at("steps").at(1).at("params").at("root") == "/data");
}

TEST_CASE("redact_tool_args_for_ticket erases the resume token from a definition run",
          "[server][sensitive_params]") {
    const nlohmann::json run = {{"definition_id", "certificates.discover_weak_keys"},
                                {"params", {{"cursor", "cv1.sealed-token-run"}, {"sources", "linux_files"}}},
                                {"approval_id", "unused"}};
    const auto out = redact_tool_args_for_ticket(run);
    REQUIRE(out.has_value());
    CHECK(out->dump().find("sealed-token") == std::string::npos);
    CHECK(out->at("params").at("sources") == "linux_files");
    // A secret key beside it is still bound by a marker, not erased: the two rules do not mix.
    nlohmann::json both = run;
    both["params"]["grant_secret"] = "s3cret";
    const auto marked = redact_tool_args_for_ticket(both);
    REQUIRE(marked.has_value());
    CHECK(marked->dump().find("<redacted:sha256:") != std::string::npos);
    CHECK(marked->dump().find("s3cret") == std::string::npos);
    CHECK(marked->dump().find("cursor") == std::string::npos);
}

// The protocols action pages under the plugin's sealed cursor, named exactly `cursor`: the server erases it by that
// key name in every shape, and every slice binds one approval subject while `family` stays.
TEST_CASE("redact_tool_args_for_ticket erases the protocols cursor from a direct call, a bundle step and a definition run",
          "[server][sensitive_params]") {
    const nlohmann::json first = {{"plugin", "certificates"},
                                  {"action", "protocols"},
                                  {"params", {{"family", "tls"}, {"cursor", "cd1.sealed-token-a.mac"}}}};
    nlohmann::json second = first;
    second["params"]["cursor"] = "cd1.sealed-token-b.mac";
    nlohmann::json none = first;
    none["params"].erase("cursor");
    const auto direct = redact_tool_args_for_ticket(first);
    REQUIRE(direct.has_value());
    CHECK(direct->dump().find("sealed-token") == std::string::npos);
    CHECK(direct->dump().find("cursor") == std::string::npos);
    CHECK(direct->at("params").at("family") == "tls"); // the rest of the request is kept
    CHECK(direct->dump() == redact_tool_args_for_ticket(second)->dump()); // every slice binds one subject
    CHECK(direct->dump() == redact_tool_args_for_ticket(none)->dump());

    const nlohmann::json bundle = {
        {"steps", nlohmann::json::array({{{"plugin", "certificates"},
                                          {"action", "protocols"},
                                          {"params", {{"cursor", "cd1.sealed-token-step.mac"}, {"family", "ssh"}}}}})}};
    const auto step = redact_tool_args_for_ticket(bundle);
    REQUIRE(step.has_value());
    CHECK(step->dump().find("sealed-token") == std::string::npos);
    CHECK(step->at("steps").at(0).at("params").at("family") == "ssh");

    const nlohmann::json run = {{"definition_id", "security.certificates.protocols"},
                                {"params", {{"cursor", "cd1.sealed-token-run.mac"}, {"family", "ipsec"}}},
                                {"approval_id", "unused"}};
    const auto def = redact_tool_args_for_ticket(run);
    REQUIRE(def.has_value());
    CHECK(def->dump().find("sealed-token") == std::string::npos);
    CHECK(def->at("params").at("family") == "ipsec");
}

// `certificates.scan` is gated AdminOrApproval, so approvals ARE minted for it: its sealed cursor must reach none of
// them, in each of the three shapes (the approvals read returns `scope_expression` to every reader).
TEST_CASE("certificates.scan approvals hold no cursor: a direct call, a bundle step and a definition run",
          "[server][sensitive_params]") {
    const auto holds_token = [](const nlohmann::json& j) { return j.dump().find("sealed-token") != std::string::npos; };
    // a direct execute_instruction call: the token is in the request (the control), never in the approval subject
    const nlohmann::json direct = {{"plugin", "certificates"},
                                   {"action", "scan"},
                                   {"params", {{"where", "container.format eq jks"}, {"cursor", "cd1.sealed-token-a"}}}};
    REQUIRE(holds_token(direct));
    nlohmann::json next_slice = direct;
    next_slice["params"]["cursor"] = "cd1.sealed-token-b";
    const auto a = redact_tool_args_for_ticket(direct);
    REQUIRE(a.has_value());
    CHECK_FALSE(holds_token(*a));
    CHECK(a->at("params").at("where") == "container.format eq jks"); // the rest of the request is kept
    CHECK(a->dump() == redact_tool_args_for_ticket(next_slice)->dump()); // every slice binds one subject
    // a bundle step
    const nlohmann::json bundle = {{"steps", nlohmann::json::array({{{"plugin", "certificates"},
                                                                    {"action", "scan"},
                                                                    {"params", {{"cursor", "cd1.sealed-token-step"},
                                                                                {"ca", "true"}}}}})}};
    REQUIRE(holds_token(bundle));
    const auto b = redact_tool_args_for_ticket(bundle);
    REQUIRE(b.has_value());
    CHECK_FALSE(holds_token(*b));
    CHECK(b->at("steps").at(0).at("params").at("ca") == "true");
    // a definition run
    const nlohmann::json run = {{"definition_id", "security.certificates.scan"},
                                {"params", {{"cursor", "cd1.sealed-token-run"}, {"source_kinds", "file"}}},
                                {"approval_id", "unused"}};
    REQUIRE(holds_token(run));
    const auto c = redact_tool_args_for_ticket(run);
    REQUIRE(c.has_value());
    CHECK_FALSE(holds_token(*c));
    CHECK(c->at("params").at("source_kinds") == "file");
}

// `certificates.walk` is the second row that declares `cursor` as its continuation parameter, and is gated
// AdminOrApproval: approvals ARE minted for it, and a cover spans its slices, so no approval record may hold a token.
TEST_CASE("certificates.walk approvals hold no cursor: a direct call, a bundle step and a definition run",
          "[server][sensitive_params]") {
    const auto holds_token = [](const nlohmann::json& j) { return j.dump().find("sealed-token") != std::string::npos; };
    const nlohmann::json direct = {{"plugin", "certificates"},
                                   {"action", "walk"},
                                   {"params", {{"source_kinds", "disk"}, {"cursor", "cd1.sealed-token-a"}}}};
    REQUIRE(holds_token(direct)); // the control: the request carries it
    nlohmann::json next_slice = direct;
    next_slice["params"]["cursor"] = "cd1.sealed-token-b";
    const auto a = redact_tool_args_for_ticket(direct);
    REQUIRE(a.has_value());
    CHECK_FALSE(holds_token(*a));
    CHECK(a->at("params").at("source_kinds") == "disk"); // the other parameters are there
    CHECK(a->dump() == redact_tool_args_for_ticket(next_slice)->dump()); // every slice binds one subject
    const nlohmann::json bundle = {{"steps", nlohmann::json::array({{{"plugin", "certificates"},
                                                                    {"action", "walk"},
                                                                    {"params", {{"cursor", "cd1.sealed-token-step"},
                                                                                {"ca", "true"}}}}})}};
    REQUIRE(holds_token(bundle));
    const auto b = redact_tool_args_for_ticket(bundle);
    REQUIRE(b.has_value());
    CHECK_FALSE(holds_token(*b));
    CHECK(b->at("steps").at(0).at("params").at("ca") == "true");
    const nlohmann::json run = {{"definition_id", "security.certificates.walk"},
                                {"params", {{"cursor", "cd1.sealed-token-run"}, {"source_kinds", "disk"}}},
                                {"approval_id", "unused"}};
    REQUIRE(holds_token(run));
    const auto c = redact_tool_args_for_ticket(run);
    REQUIRE(c.has_value());
    CHECK_FALSE(holds_token(*c));
    CHECK(c->at("params").at("source_kinds") == "disk");
}

TEST_CASE("cursor is an unretained key and NOT a secret key", "[server][sensitive_params]") {
    CHECK(is_unretained_instruction_param_key("cursor"));
    CHECK_FALSE(is_unretained_instruction_param_key("Cursor")); // exact keys only
    CHECK_FALSE(is_unretained_instruction_param_key("root"));
    CHECK_FALSE(is_unretained_instruction_param_key(""));
    // The secret classification (read by the Console mask, the definition hint and the hardware form)
    // must not gain it: a resume token must not make a form mask its field.
    CHECK_FALSE(is_redacted_instruction_param_key("cursor"));
    for (const auto key : kRedactedInstructionParamKeys)
        CHECK_FALSE(is_unretained_instruction_param_key(key));
    for (const auto key : kUnretainedInstructionParamKeys)
        CHECK_FALSE(is_redacted_instruction_param_key(key));
}

// `imprint.find` takes the digests it is asked for as `digests` and its `after` position beside them. The digests
// are an indicator list: no execution record, approval subject or schedule keeps one, and so one approval covers a
// lookup of any digests. The position, the sizes and the rehash flag are ordinary parameters and are kept.
TEST_CASE("imprint.find: digests are erased from the execution record and the approval subject, and refused in a schedule",
          "[server][sensitive_params]") {
    const std::string digests(64, 'a');
    CHECK(is_unretained_instruction_param_key("digests"));
    CHECK_FALSE(is_unretained_instruction_param_key("digest"));
    CHECK_FALSE(is_unretained_instruction_param_key("Digests"));
    CHECK_FALSE(is_redacted_instruction_param_key("digests")); // not a secret: a form must not mask its field

    std::unordered_map<std::string, std::string> params{
        {"digests", digests}, {"after", "412.3"}, {"sizes", "48213"}, {"rehash", "true"}};
    const auto kept = redact_sensitive_instruction_params(params);
    CHECK(kept.count("digests") == 0);
    CHECK(kept.at("after") == "412.3");
    CHECK(kept.at("sizes") == "48213"); // a size is an ordinary parameter, kept in the record
    CHECK(kept.at("rehash") == "true");
    CHECK(params.count("digests") == 1); // the live dispatch still uses the raw map

    const auto holds_digests = [&](const nlohmann::json& j) { return j.dump().find(digests) != std::string::npos; };
    const nlohmann::json direct = {{"plugin", "imprint"}, {"action", "find"}, {"params", {{"digests", digests}}}};
    REQUIRE(holds_digests(direct));
    nlohmann::json other = direct;
    other["params"]["digests"] = std::string(64, 'b');
    const auto a = redact_tool_args_for_ticket(direct);
    REQUIRE(a.has_value());
    CHECK_FALSE(holds_digests(*a));
    CHECK(a->dump() == redact_tool_args_for_ticket(other)->dump()); // any digests bind one subject
    const nlohmann::json bundle = {{"steps", nlohmann::json::array({{{"plugin", "imprint"},
                                                                    {"action", "find"},
                                                                    {"params", {{"digests", digests}}}}})}};
    REQUIRE(holds_digests(bundle));
    CHECK_FALSE(holds_digests(*redact_tool_args_for_ticket(bundle)));
    const nlohmann::json run = {{"definition_id", "crossplatform.imprint.find"},
                                {"params", {{"digests", digests}}},
                                {"approval_id", "unused"}};
    REQUIRE(holds_digests(run));
    CHECK_FALSE(holds_digests(*redact_tool_args_for_ticket(run)));

    CHECK(schedule_params_contain_unretained_key(R"({"digests":"aa"})"));
    CHECK_FALSE(schedule_params_contain_sensitive_key(R"({"digests":"aa"})"));
}

TEST_CASE("schedule_params_contain_unretained_key is true for a cursor and false without one",
          "[server][sensitive_params]") {
    CHECK(schedule_params_contain_unretained_key(R"({"root":"/data","cursor":"fsv1.x"})"));
    CHECK(schedule_params_contain_unretained_key(R"({"cursor":""})"));
    CHECK_FALSE(schedule_params_contain_unretained_key(R"({"root":"/data","pattern":"*.bin"})"));
    CHECK_FALSE(schedule_params_contain_unretained_key("{}"));
    CHECK_FALSE(schedule_params_contain_unretained_key("not json"));
    CHECK_FALSE(schedule_params_contain_unretained_key("[1,2,3]"));
    CHECK_FALSE(schedule_params_contain_unretained_key(""));
    // The two refusals are independent: a secret is not an unretained key, and the reverse.
    CHECK_FALSE(schedule_params_contain_unretained_key(R"({"grant_secret":"x"})"));
    CHECK_FALSE(schedule_params_contain_sensitive_key(R"({"cursor":"fsv1.x"})"));
}

// The four components actions take an optional `cursor` and an optional `root`. The cursor is the agent's own
// sealed resume token: no record, approval subject or schedule holds one, while the root is an ordinary
// parameter and is kept.
TEST_CASE("components: the cursor is erased from the execution record, the approval subject and refused in a schedule, "
          "the root is kept",
          "[server][sensitive_params]") {
    const auto holds_token = [](const nlohmann::json& j) { return j.dump().find("sealed-token") != std::string::npos; };
    // the execution record
    const auto record =
        redact_sensitive_instruction_params({{"root", "/opt/app"}, {"cursor", "cc1.sealed-token-a.mac"}, {"kinds", "java"}});
    CHECK(record.at("root") == "/opt/app");
    CHECK(record.at("kinds") == "java");
    CHECK_FALSE(record.contains("cursor"));
    // the approval subject: a direct call, a bundle step and a definition run
    const nlohmann::json direct = {{"plugin", "components"},
                                   {"action", "java"},
                                   {"params", {{"root", "/opt/app"}, {"cursor", "cc1.sealed-token-a.mac"}}}};
    REQUIRE(holds_token(direct));
    nlohmann::json next_slice = direct;
    next_slice["params"]["cursor"] = "cc1.sealed-token-b.mac";
    const auto a = redact_tool_args_for_ticket(direct);
    REQUIRE(a.has_value());
    CHECK_FALSE(holds_token(*a));
    CHECK(a->at("params").at("root") == "/opt/app");
    CHECK(a->dump() == redact_tool_args_for_ticket(next_slice)->dump()); // every slice binds one subject
    const nlohmann::json bundle = {{"steps", nlohmann::json::array({{{"plugin", "components"},
                                                                    {"action", "native"},
                                                                    {"params", {{"cursor", "cc1.sealed-token-step.mac"},
                                                                                {"root", "/opt/app"}}}}})}};
    REQUIRE(holds_token(bundle));
    const auto b = redact_tool_args_for_ticket(bundle);
    REQUIRE(b.has_value());
    CHECK_FALSE(holds_token(*b));
    CHECK(b->at("steps").at(0).at("params").at("root") == "/opt/app");
    const nlohmann::json run = {{"definition_id", "crossplatform.components.python"},
                                {"params", {{"cursor", "cc1.sealed-token-run.mac"}, {"root", "/opt/app"}}},
                                {"approval_id", "unused"}};
    REQUIRE(holds_token(run));
    const auto c = redact_tool_args_for_ticket(run);
    REQUIRE(c.has_value());
    CHECK_FALSE(holds_token(*c));
    CHECK(c->at("params").at("root") == "/opt/app");
    // a schedule refuses a cursor and accepts a root
    CHECK(schedule_params_contain_unretained_key(R"({"root":"/opt/app","cursor":"cc1.x.y"})"));
    CHECK_FALSE(schedule_params_contain_unretained_key(R"({"root":"/opt/app"})"));
}

TEST_CASE("a ticket subject holds no credential for the ticket-gated tools that take one",
          "[sensitive_params][security]") {
    const auto bound = [](std::string_view tool, nlohmann::json args, std::string_view extra = {}) {
        const auto red = redact_tool_args_for_ticket(tool, std::move(args), nullptr, extra);
        REQUIRE(red.has_value());
        return red->dump();
    };
    const auto secret_free = [&](std::string_view tool, nlohmann::json args, const char* needle,
                                 std::string_view extra = {}) {
        const std::string out = bound(tool, std::move(args), extra);
        INFO(tool << " -> " << out);
        CHECK(out.find(needle) == std::string::npos);
        CHECK(out.find("<redacted:sha256:") != std::string::npos);
    };
    secret_free("set_plugin_secret", {{"plugin", "p"}, {"key", "k"}, {"value", "hunter2-plugin"}},
                "hunter2-plugin");
    secret_free("create_offload_target",
                {{"name", "n"}, {"auth_credential", "hunter2-offload"}}, "hunter2-offload");
    secret_free("activate_platform_license",
                {{"organization", "o"}, {"license_key", "hunter2-license"}}, "hunter2-license");
    // set_runtime_config: the value is a credential only for a secret config key; the caller of
    // the redactor says so.
    secret_free("set_runtime_config", {{"key", "oidc_client_secret"}, {"value", "hunter2-oidc"}},
                "hunter2-oidc", "value");

    // The same argument name on a tool that does not hold a credential there is untouched: an
    // approver reads the plugin config value they are approving.
    CHECK(bound("set_plugin_config", {{"plugin", "p"}, {"key", "k"}, {"value", "visible"}})
              .find("visible") != std::string::npos);
    CHECK(bound("set_runtime_config", {{"key", "some_flag"}, {"value", "visible"}})
              .find("visible") != std::string::npos);

    // The marker binds the value: a recall with a different credential does not match.
    CHECK(bound("set_plugin_secret", {{"plugin", "p"}, {"key", "k"}, {"value", "one"}}) !=
          bound("set_plugin_secret", {{"plugin", "p"}, {"key", "k"}, {"value", "two"}}));
    CHECK(bound("set_plugin_secret", {{"plugin", "p"}, {"key", "k"}, {"value", "one"}}) ==
          bound("set_plugin_secret", {{"plugin", "p"}, {"key", "k"}, {"value", "one"}}));
}

TEST_CASE("a ticket for create_result_set covers the payload keys other tickets leave out",
          "[sensitive_params][security]") {
    const auto bound = [](std::string_view tool, const char* cursor) {
        const auto red = redact_tool_args_for_ticket(
            tool, {{"source_payload", {{"cursor", cursor}, {"digests", cursor}}}}, nullptr, {});
        REQUIRE(red.has_value());
        return red->dump();
    };
    CHECK(bound("create_result_set", "first") != bound("create_result_set", "second"));
    CHECK(bound("create_result_set", "first") == bound("create_result_set", "first"));
    CHECK(bound("create_result_set", "first").find("first") == std::string::npos);
    CHECK(bound("execute_instruction", "first") == bound("execute_instruction", "second"));
}
