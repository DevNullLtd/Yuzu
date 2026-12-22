// The audit-only admission for the supervised MCP tier (guardian_audit_only.hpp): the predicate,
// the closed route table and the request-scoped fact. Exact outcomes only.

#include "guardian_audit_only.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_set>
#include <type_traits>
#include <utility>
#include <vector>

using namespace yuzu::server::guardian;
using yuzu::server::GuaranteedStateRuleRow;
using nlohmann::json;

namespace {

std::string registry_spec(const std::string& hive, const json& key, const json& value_name) {
    json params = {{"hive", hive}, {"key", key}, {"value_type", "REG_DWORD"}, {"expected", "1"}};
    if (!value_name.is_null())
        params["value_name"] = value_name;
    return json{{"spark", {{"type", "registry-change"}}},
                {"assertion", {{"type", "registry-value-equals"}, {"params", params}}}}
        .dump();
}

bool admitted(const std::string& key, const std::string& value = "Flag",
              const std::string& hive = "HKLM") {
    return judge_audit_only("audit", registry_spec(hive, key, value)).admitted();
}

} // namespace

TEST_CASE("audit-only: every registry target on the allow-list is admitted", "[guardian][audit_only]") {
    // The 42 distinct targets, each an HKLM REG_DWORD posture flag.
    const std::vector<std::pair<std::string, std::string>> targets = {
        {"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "NoDriveTypeAutoRun"},
        {"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "ConsentPromptBehaviorAdmin"},
        {"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "ConsentPromptBehaviorUser"},
        {"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "EnableInstallerDetection"},
        {"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "EnableLUA"},
        {"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "EnableVirtualization"},
        {"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "FilterAdministratorToken"},
        {"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "PromptOnSecureDesktop"},
        {"SOFTWARE\\Policies\\Microsoft\\Windows Defender", "PUAProtection"},
        {"SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection", "DisableRealtimeMonitoring"},
        {"SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient", "EnableMulticast"},
        {"SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "MinEncryptionLevel"},
        {"SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "fDisableCdm"},
        {"SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "fPromptForPassword"},
        {"SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile", "EnableFirewall"},
        {"SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile", "EnableFirewall"},
        {"SOFTWARE\\Policies\\Microsoft\\Windows\\Explorer", "NoAutoplayfornonVolume"},
        {"SOFTWARE\\Policies\\Microsoft\\Windows\\Installer", "AlwaysInstallElevated"},
        {"SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging", "EnableScriptBlockLogging"},
        {"SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices", "Deny_All"},
        {"SOFTWARE\\Policies\\Microsoft\\Windows\\System", "EnableSmartScreen"},
        {"SOFTWARE\\Policies\\Microsoft\\Windows\\WinRM\\Service", "AllowBasic"},
        {"SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU", "NoAutoUpdate"},
        {"SYSTEM\\CurrentControlSet\\Control\\Lsa", "EveryoneIncludesAnonymous"},
        {"SYSTEM\\CurrentControlSet\\Control\\Lsa", "LimitBlankPasswordUse"},
        {"SYSTEM\\CurrentControlSet\\Control\\Lsa", "LmCompatibilityLevel"},
        {"SYSTEM\\CurrentControlSet\\Control\\Lsa", "NoLMHash"},
        {"SYSTEM\\CurrentControlSet\\Control\\Lsa", "RestrictAnonymous"},
        {"SYSTEM\\CurrentControlSet\\Control\\Lsa", "RestrictAnonymousSAM"},
        {"SYSTEM\\CurrentControlSet\\Control\\Lsa", "RunAsPPL"},
        {"SYSTEM\\CurrentControlSet\\Control\\Lsa", "SCENoApplyLegacyAuditPolicy"},
        {"SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0", "NTLMMinClientSec"},
        {"SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0", "NTLMMinServerSec"},
        {"SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0", "allownullsessionfallback"},
        {"SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest", "UseLogonCredential"},
        {"SYSTEM\\CurrentControlSet\\Control\\Terminal Server", "fDenyTSConnections"},
        {"SYSTEM\\CurrentControlSet\\Services\\LDAP", "LDAPClientIntegrity"},
        {"SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", "RequireSecuritySignature"},
        {"SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", "RestrictNullSessAccess"},
        {"SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", "SMB1"},
        {"SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters", "RequireSecuritySignature"},
        {"SYSTEM\\CurrentControlSet\\Services\\Spooler", "Start"},
    };
    for (const auto& [key, value] : targets) {
        INFO(key << " / " << value);
        CHECK(admitted(key, value));
    }
    // The two file-exists rules of the same baseline.
    CHECK(judge_audit_only("audit", R"({"assertion":{"type":"file-exists","params":{"path":"C:\\Program Files\\WindowsApps\\MSTeams\\ms-teams.exe"}}})").admitted());
    CHECK(judge_audit_only("audit", R"({"assertion":{"type":"file-exists","params":{"path":"C:\\Program Files\\Zoom\\bin\\Zoom.exe"}}})").admitted());
    // The same key by ControlSet001 and in another case folds to the same answer.
    CHECK(admitted("SYSTEM\\ControlSet001\\Control\\Lsa", "RunAsPPL"));
    CHECK(admitted("system\\currentcontrolset\\control\\lsa", "runasppl"));
    // A spelling the server would have to rewrite to judge is refused, never rewritten: a forward
    // slash (legal inside a key name), a doubled, leading or trailing separator, a Wow6432Node
    // component and the angle brackets of the ControlSet sentinel.
    CHECK_FALSE(admitted("system/currentcontrolset/control/lsa/", "runasppl"));
    CHECK_FALSE(admitted("SYSTEM\\CurrentControlSet\\Control\\Lsa\\", "RunAsPPL"));
    CHECK_FALSE(admitted("SYSTEM\\\\CurrentControlSet\\\\Control\\\\Lsa", "RunAsPPL"));
    CHECK_FALSE(admitted("\\SYSTEM\\CurrentControlSet\\Control\\Lsa", "RunAsPPL"));
    CHECK_FALSE(admitted("SYSTEM\\<cs>\\Control\\Lsa", "RunAsPPL"));
    CHECK_FALSE(admitted("SOFTWARE\\WOW6432Node\\Policies\\Microsoft\\Windows Defender", "PUAProtection"));
}

TEST_CASE("audit-only: a registry target outside the allow-list, or spelled to dodge it, is refused",
          "[guardian][audit_only][security]") {
    // Credential material and anything not named by the allow-list.
    CHECK_FALSE(admitted("SAM", "x"));
    CHECK_FALSE(admitted("SAM\\SAM\\Domains\\Account\\Users", "F"));
    CHECK_FALSE(admitted("SECURITY\\Policy\\Secrets", "x"));
    CHECK_FALSE(admitted("SECURITY\\Cache", "NL$1"));
    CHECK_FALSE(admitted("SYSTEM\\CurrentControlSet\\Control\\Lsa\\Secrets", "x"));
    CHECK_FALSE(admitted("SYSTEM\\CurrentControlSet\\Control\\Lsa\\JD", "Lookup"));
    CHECK_FALSE(admitted("SYSTEM\\CurrentControlSet\\Control\\Lsa\\Skew1", "SkewMatrix"));
    CHECK_FALSE(admitted("SYSTEM\\ControlSet002\\Control\\Lsa\\GBG", "GrafBlumGroup"));
    CHECK_FALSE(admitted("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "DefaultPassword"));
    CHECK_FALSE(admitted("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "CachedLogonsCount"));
    CHECK_FALSE(admitted("SYSTEM\\CurrentControlSet\\Services\\Spooler", "ImagePath"));
    CHECK_FALSE(admitted("SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", "ImagePath"));
    CHECK_FALSE(admitted("SYSTEM\\CurrentControlSet\\Services\\SNMP\\Parameters\\ValidCommunities", "public"));
    CHECK_FALSE(admitted("SOFTWARE\\Simon Tatham\\PuTTY\\Sessions\\x", "ProxyPassword"));
    CHECK_FALSE(admitted("SOFTWARE\\Microsoft\\Cryptography\\DPAPI", "x"));
    // A value set that is named for an entry admits only those values; the default value is not
    // one of them.
    CHECK_FALSE(admitted("SYSTEM\\CurrentControlSet\\Services\\Spooler", ""));
    CHECK_FALSE(admitted("SYSTEM\\CurrentControlSet\\Services\\Spooler", "start2"));
    // Hives: only HKLM.
    CHECK_FALSE(admitted("SOFTWARE\\Policies\\Microsoft\\Windows Defender", "PUAProtection", "HKCU"));
    CHECK_FALSE(admitted("SOFTWARE\\Policies\\Microsoft\\Windows Defender", "PUAProtection", "HKU"));
    CHECK_FALSE(admitted("SOFTWARE\\Policies\\Microsoft\\Windows Defender", "PUAProtection", "HKCR"));
    CHECK_FALSE(admitted("SOFTWARE\\Policies\\Microsoft\\Windows Defender", "PUAProtection", "hklm"));
    CHECK_FALSE(admitted("SOFTWARE\\Policies\\Microsoft\\Windows Defender", "PUAProtection", ""));
    // Spellings that name a native or hive-prefixed path, or traverse.
    CHECK_FALSE(admitted("Registry\\Machine\\SAM", "x"));
    CHECK_FALSE(admitted("HKEY_LOCAL_MACHINE\\SAM", "x"));
    CHECK_FALSE(admitted("HKLM\\SOFTWARE\\Policies", "x"));
    CHECK_FALSE(admitted("SOFTWARE\\Policies\\..\\..\\SAM", "x"));
    CHECK_FALSE(admitted("SOFTWARE\\Policies\\.\\x", "x"));
    CHECK_FALSE(admitted("a\\..\\SAM", "x"));
    // A NUL truncates the key inside the OS call while the server sees the longer text.
    CHECK_FALSE(admitted(std::string("SAM\0\\SOFTWARE\\Policies", 21), "x"));
    CHECK_FALSE(admitted("SOFTWARE\\Policies\\caf\xC3\xA9", "x"));
    CHECK_FALSE(admitted("SOFTWARE\\Policies\\x", std::string("a\0b", 3)));
    CHECK_FALSE(admitted(std::string(2000, 'a'), "x"));
    CHECK_FALSE(admitted("", "x"));
    CHECK_FALSE(admitted("\\\\", "x"));
    // A prefix of an allow-listed subtree is not the subtree, and an exact-key entry is not a
    // subtree.
    CHECK_FALSE(admitted("SOFTWARE", "x"));
    CHECK_FALSE(admitted("SOFTWARE\\Microsoft", "x"));
    CHECK_FALSE(admitted("SYSTEM\\CurrentControlSet\\Control", "x"));
    CHECK_FALSE(admitted("SYSTEM\\CurrentControlSet", "x"));
}

TEST_CASE("audit-only: the mode and the spec shape fail closed", "[guardian][audit_only][security]") {
    const std::string ok = registry_spec("HKLM", "SYSTEM\\CurrentControlSet\\Control\\Lsa", "RunAsPPL");
    CHECK(judge_audit_only("audit", ok).admitted());
    // The mode is an exact string: the agent treats any other value as audit, the server must not.
    for (const char* mode : {"enforce", "AUDIT", "Audit", "audit ", "", "alert-only"}) {
        INFO(mode);
        CHECK(judge_audit_only(mode, ok).why == AuditOnlyRefusal::kNotAuditMode);
    }
    // A malformed or absent spec is never admitted.
    for (const char* spec : {"", "{", "[]", "null", "{}", R"({"assertion":5})",
                             R"({"assertion":{}})", R"({"assertion":{"type":5,"params":{}}})",
                             R"({"assertion":{"type":"registry-value-equals"}})",
                             R"({"assertion":{"type":"registry-value-equals","params":[]}})"}) {
        INFO(spec);
        CHECK(judge_audit_only("audit", spec).why == AuditOnlyRefusal::kMalformedSpec);
    }
    // A present member of another type is malformed, never read as empty.
    CHECK(judge_audit_only("audit", registry_spec("HKLM", 5, "RunAsPPL")).why ==
          AuditOnlyRefusal::kMalformedSpec);
    CHECK(judge_audit_only("audit", registry_spec("HKLM", "SYSTEM\\CurrentControlSet\\Control\\Lsa", 7)).why ==
          AuditOnlyRefusal::kMalformedSpec);
    // An assertion type the predicate does not know is refused.
    CHECK(judge_audit_only("audit", R"({"assertion":{"type":"run-command","params":{}}})").why ==
          AuditOnlyRefusal::kUnsupportedAssertion);
}

TEST_CASE("audit-only: file hashing is never admitted; file-exists and service rules are admitted only "
          "for exact list entries of an acceptable shape",
          "[guardian][audit_only][security]") {
    const auto file = [](const char* type, const std::string& path) {
        return json{{"assertion", {{"type", type}, {"params", {{"path", path}}}}}}.dump();
    };
    CHECK(judge_audit_only("audit", file("file-hash-equals", "C:\\Program Files\\Zoom\\bin\\Zoom.exe")).why ==
          AuditOnlyRefusal::kFileHashAssertion);
    CHECK(judge_audit_only("audit", file("file-exists", "C:\\Program Files\\Zoom\\bin\\Zoom.exe")).admitted());
    // The match is exact and ignores case; any other path of an acceptable shape is not on the list.
    CHECK(judge_audit_only("audit", file("file-exists", "c:\\program files\\zoom\\bin\\ZOOM.EXE")).admitted());
    CHECK(judge_audit_only("audit", file("file-exists", "C:\\Program Files\\WindowsApps\\MSTeams\\ms-teams.exe")).admitted());
    for (const char* off_list : {"C:/Users/Public/Teams/Update.exe", "/usr/bin/sudo",
                                 "C:\\Program Files\\Zoom\\bin\\Zoom.exe.bak",
                                 "C:/Program Files/Zoom/bin/Zoom.exe", "C:\\Windows\\System32\\cmd.exe"}) {
        INFO(off_list);
        CHECK(judge_audit_only("audit", file("file-exists", off_list)).why == AuditOnlyRefusal::kFileTarget);
    }
    for (const char* bad : {"\\\\host\\c$\\x", "//host/share/x", "\\/host/share/x", "/\\host\\share\\x", "\\\\?\\GLOBALROOT\\Device\\x",
                            "\\\\.\\PhysicalDrive0", "C:\\x::$DATA", "C:\\PROGRA~1\\x", "C:\\a\\..\\b",
                            "C:\\a\\.\\b", "relative\\path", "C:\\a\\nul", "C:\\a\\COM1.txt", "C:\\a\\b.",
                            "C:\\a\\b ", "%SystemRoot%\\x", "/proc/1/environ", "/sys/kernel/x",
                            "/dev/null", "/etc/../etc/shadow", "", "C:\\caf\xC3\xA9"}) {
        INFO(bad);
        CHECK(judge_audit_only("audit", file("file-exists", bad)).why == AuditOnlyRefusal::kFileTarget);
    }
    CHECK(judge_audit_only("audit", file("file-exists", std::string("C:\\a\0b", 6))).why ==
          AuditOnlyRefusal::kFileTarget);
    const auto svc = [](const char* type, const char* name) {
        return json{{"assertion", {{"type", type}, {"params", {{"service_name", name}}}}}}.dump();
    };
    // Exact (assertion type, service name) pairs, the name without regard to case.
    CHECK(judge_audit_only("audit", svc("service-stopped", "Spooler")).admitted());
    CHECK(judge_audit_only("audit", svc("service-stopped", "REMOTEREGISTRY")).admitted());
    CHECK(judge_audit_only("audit", svc("service-running", "wuauserv")).admitted());
    CHECK(judge_audit_only("audit", svc("service-running", "CSFalconService")).admitted());
    // The right name under the other assertion type, a service the list does not name, a
    // near-miss spelling and an empty name are not admitted.
    CHECK(judge_audit_only("audit", svc("service-running", "Spooler")).why == AuditOnlyRefusal::kServiceTarget);
    CHECK(judge_audit_only("audit", svc("service-stopped", "wuauserv")).why == AuditOnlyRefusal::kServiceTarget);
    CHECK(judge_audit_only("audit", svc("service-running", "sshd")).why == AuditOnlyRefusal::kServiceTarget);
    CHECK(judge_audit_only("audit", svc("service-running", "wuauserv2")).why == AuditOnlyRefusal::kServiceTarget);
    CHECK(judge_audit_only("audit", svc("service-running", " wuauserv")).why == AuditOnlyRefusal::kServiceTarget);
    CHECK(judge_audit_only("audit", svc("service-running", "")).why == AuditOnlyRefusal::kMalformedSpec);
    CHECK(judge_audit_only("audit", R"({"assertion":{"type":"service-running","params":{}}})").why ==
          AuditOnlyRefusal::kMalformedSpec);
}

TEST_CASE("audit-only: a set is admitted only when every rule is", "[guardian][audit_only]") {
    GuaranteedStateRuleRow a;
    a.rule_id = "a";
    a.enforcement_mode = "audit";
    a.spec_json = registry_spec("HKLM", "SYSTEM\\CurrentControlSet\\Control\\Lsa", "RunAsPPL");
    GuaranteedStateRuleRow b = a;
    b.rule_id = "b";
    std::vector<GuaranteedStateRuleRow> rules{a, b};
    CHECK(rules_are_audit_only(rules));
    CHECK(rules_are_audit_only({})); // an empty set sends nothing
    rules[1].enforcement_mode = "enforce";
    CHECK_FALSE(rules_are_audit_only(rules));
    // An enforce rule that is DISABLED is still in the set the push reads: refused all the same.
    rules[1].enabled = false;
    CHECK_FALSE(rules_are_audit_only(rules));
    // remediation.type never decides: an `enforce` remediation block on an audit rule is still an
    // audit rule on the agent, and an `alert-only` one on an enforce rule is still enforce.
    json with_remediation = json::parse(a.spec_json);
    with_remediation["remediation"] = {{"type", "enforce"}};
    CHECK(judge_audit_only("audit", with_remediation.dump()).admitted());
    with_remediation["remediation"] = {{"type", "alert-only"}};
    CHECK_FALSE(judge_audit_only("enforce", with_remediation.dump()).admitted());
}

TEST_CASE("audit-only: the rule-create body fact needs an explicit audit mode and a structured spec",
          "[guardian][audit_only][security]") {
    const auto body = [](json overrides) {
        json b = {{"rule_id", "r1"},
                  {"name", "n"},
                  {"enforcement_mode", "audit"},
                  {"spark", {{"type", "registry-change"}}},
                  {"assertion", {{"type", "registry-value-equals"},
                                 {"params", {{"hive", "HKLM"},
                                             {"key", "SYSTEM\\CurrentControlSet\\Control\\Lsa"},
                                             {"value_name", "RunAsPPL"},
                                             {"value_type", "REG_DWORD"},
                                             {"expected", "1"}}}}},
                  {"remediation", {{"type", "alert-only"}}}};
        for (auto& [k, v] : overrides.items()) {
            if (v.is_null())
                b.erase(k);
            else
                b[k] = v;
        }
        return b.dump();
    };
    CHECK(rule_create_body_is_audit_only(body({})));
    CHECK_FALSE(rule_create_body_is_audit_only(body({{"enforcement_mode", nullptr}}))); // omitted = enforce
    CHECK_FALSE(rule_create_body_is_audit_only(body({{"enforcement_mode", "enforce"}})));
    CHECK_FALSE(rule_create_body_is_audit_only(body({{"enforcement_mode", "AUDIT"}})));
    CHECK_FALSE(rule_create_body_is_audit_only(body({{"enforcement_mode", 1}})));
    CHECK_FALSE(rule_create_body_is_audit_only(body({{"spark", nullptr}, {"assertion", nullptr}}))); // legacy
    CHECK_FALSE(rule_create_body_is_audit_only("not json"));
    CHECK_FALSE(rule_create_body_is_audit_only("[]"));
    CHECK_FALSE(rule_create_body_is_audit_only(""));
    // An audit rule that targets credential material is refused even though its mode is audit.
    CHECK_FALSE(rule_create_body_is_audit_only(body(
        {{"assertion", {{"type", "registry-value-equals"},
                        {"params", {{"hive", "HKLM"},
                                    {"key", "SAM\\SAM"},
                                    {"value_name", "F"},
                                    {"value_type", "REG_DWORD"},
                                    {"expected", "1"}}}}}})));
}

TEST_CASE("audit-only: the route table is closed and matches on segment boundaries",
          "[guardian][audit_only][security]") {
    CHECK(audit_only_route_for("POST", "/api/v1/guaranteed-state/rules") == AuditOnlyRoute::kRuleCreate);
    CHECK(audit_only_route_for("POST", "/api/v1/guaranteed-state/push") == AuditOnlyRoute::kPush);
    CHECK(audit_only_route_for("POST", "/fragments/guardian/baselines") == AuditOnlyRoute::kBaselineCreate);
    CHECK(audit_only_route_for("POST", "/fragments/guardian/baseline/bl-1.x_2") == AuditOnlyRoute::kBaselineEdit);
    CHECK(audit_only_route_for("POST", "/fragments/guardian/baseline/bl1/deploy") == AuditOnlyRoute::kBaselineDeploy);
    for (const char* no : {"/api/v1/guaranteed-state/rules/", "/api/v1/guaranteed-state/rules/r1",
                           "/api/v1/guaranteed-state/pushx", "/api/v1/guaranteed-state/push/x",
                           "/fragments/guardian/baseline/bl1/delete", "/fragments/guardian/baseline/",
                           "/fragments/guardian/baseline/bl1/deploy/x",
                           "/fragments/guardian/baseline/bl1/deployx",
                           "/fragments/guardian/baseline/a/b/deploy",
                           "/fragments/guardian/baseline/bl 1", "/fragments/guardian/baselines/x",
                           "/mcp/v1/", "/api/v1/guaranteed-state/rules?x=1", ""}) {
        INFO(no);
        CHECK_FALSE(is_audit_only_route("POST", no));
    }
    for (const char* method : {"GET", "PUT", "DELETE", "post", ""})
        CHECK_FALSE(is_audit_only_route(method, "/api/v1/guaranteed-state/push"));
}

TEST_CASE("audit-only: the mirror decision needs a supervised token, the exact pair, and a scope for "
          "that route whose fact is audit-only",
          "[guardian][audit_only][security]") {
    const auto push = [](std::string_view tier, std::string_view sec, std::string_view op) {
        return rest_audit_only_admits(tier, sec, op, "POST", "/api/v1/guaranteed-state/push");
    };
    // No scope: ticket required.
    CHECK_FALSE(push("supervised", "GuaranteedState", "Push"));
    {
        AuditOnlyAdmissionScope scope(AuditOnlyRoute::kPush, /*audit_only=*/true);
        CHECK(push("supervised", "GuaranteedState", "Push"));
        // Another tier, an untiered caller, the wrong pair, another method or path.
        CHECK_FALSE(push("operator", "GuaranteedState", "Push"));
        CHECK_FALSE(push("readonly", "GuaranteedState", "Push"));
        CHECK_FALSE(push("", "GuaranteedState", "Push"));
        CHECK_FALSE(push("supervised", "GuaranteedState", "Write"));
        CHECK_FALSE(push("supervised", "GuaranteedState", "Delete"));
        CHECK_FALSE(push("supervised", "Infrastructure", "Push"));
        CHECK_FALSE(rest_audit_only_admits("supervised", "GuaranteedState", "Push", "GET",
                                           "/api/v1/guaranteed-state/push"));
        // The scope belongs to ONE route: it admits nothing on another.
        CHECK_FALSE(rest_audit_only_admits("supervised", "GuaranteedState", "Write", "POST",
                                           "/api/v1/guaranteed-state/rules"));
        CHECK_FALSE(rest_audit_only_admits("supervised", "GuaranteedState", "Push", "POST",
                                           "/fragments/guardian/baseline/b1/deploy"));
        // A scope with a refused fact admits nothing, and an inner scope decides.
        {
            AuditOnlyAdmissionScope refused(AuditOnlyRoute::kPush, /*audit_only=*/false);
            CHECK_FALSE(push("supervised", "GuaranteedState", "Push"));
        }
        CHECK(push("supervised", "GuaranteedState", "Push"));
    }
    // Gone with its scope: nothing lingers on the thread.
    CHECK_FALSE(push("supervised", "GuaranteedState", "Push"));
    CHECK(AuditOnlyAdmissionScope::current() == nullptr);
    // Each route admits only its own pair: Write for create and edit, Push for deploy and push.
    {
        AuditOnlyAdmissionScope s(AuditOnlyRoute::kBaselineDeploy, true, /*require_all_audit=*/true);
        CHECK(AuditOnlyAdmissionScope::current()->require_all_audit());
        CHECK(rest_audit_only_admits("supervised", "GuaranteedState", "Push", "POST",
                                     "/fragments/guardian/baseline/b1/deploy"));
        CHECK_FALSE(rest_audit_only_admits("supervised", "GuaranteedState", "Write", "POST",
                                           "/fragments/guardian/baseline/b1/deploy"));
    }
    {
        AuditOnlyAdmissionScope s(AuditOnlyRoute::kBaselineEdit, true);
        CHECK(rest_audit_only_admits("supervised", "GuaranteedState", "Write", "POST",
                                     "/fragments/guardian/baseline/b1"));
        CHECK_FALSE(rest_audit_only_admits("supervised", "GuaranteedState", "Push", "POST",
                                           "/fragments/guardian/baseline/b1"));
    }
}

TEST_CASE("audit-only: the allow-list is exact (key, value) pairs, never a subtree",
          "[guardian][audit_only][security]") {
    // A value the list does not name, under a key it does: an audit rule reports the live value on
    // drift, so the value is the thing admitted.
    CHECK_FALSE(admitted("SYSTEM\\CurrentControlSet\\Control\\Lsa", "Notification Packages"));
    CHECK_FALSE(admitted("SYSTEM\\CurrentControlSet\\Control\\Lsa", ""));
    CHECK_FALSE(admitted("SYSTEM\\CurrentControlSet\\Control\\Lsa", "RunAsPPL2"));
    CHECK_FALSE(admitted("SYSTEM\\CurrentControlSet\\Control\\Lsa", "RunAsPP"));
    CHECK_FALSE(admitted("SOFTWARE\\Policies\\Microsoft\\Windows Defender", "DisableAntiSpyware"));
    // A key beneath an admitted policy area, and a sibling the list does not name.
    CHECK_FALSE(admitted("SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Policy Manager", "PUAProtection"));
    CHECK_FALSE(admitted("SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Policy Manager", "DeviceTagOrBlob"));
    CHECK_FALSE(admitted("SOFTWARE\\Policies\\Microsoft\\Windows\\WinRM\\Service", "AllowUnencryptedTraffic"));
    CHECK_FALSE(admitted("SOFTWARE\\Microsoft\\Windows Defender\\Windows Defender Advanced Threat Protection\\Status", "OnboardingInfo"));
    CHECK_FALSE(admitted("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "legalnoticetext"));
    CHECK_FALSE(admitted("SYSTEM\\CurrentControlSet\\Services\\Spooler", "Start2"));
}

TEST_CASE("audit-only: file-exists forms a Windows agent reads differently are refused for a "
          "'/'-rooted path as well",
          "[guardian][audit_only][security]") {
    const auto file = [](const char* type, const std::string& path) {
        return json{{"assertion", {{"type", type}, {"params", {{"path", path}}}}}}.dump();
    };
    for (const char* bad : {"/x::$DATA", "/a/nul", "/a/COM1", "/a/b.", "/a/b ", "/a:b",
                            "\\/host/share/x", "/\\host\\share", "/proc/1/environ"}) {
        INFO(bad);
        CHECK(judge_audit_only("audit", file("file-exists", bad)).why == AuditOnlyRefusal::kFileTarget);
    }
    CHECK(judge_audit_only("audit", file("file-exists", "/usr/bin/sudo")).why == AuditOnlyRefusal::kFileTarget); // shape ok, not on the list
}

TEST_CASE("audit-only: a set a ticket-free call would store or send must be non-empty",
          "[guardian][audit_only][security]") {
    CHECK(rules_are_audit_only({})); // vacuous: the predicate itself
    CHECK_FALSE(audit_set_admitted({}));
    std::vector<GuaranteedStateRuleRow> one(1);
    one[0].rule_id = "a1";
    one[0].enforcement_mode = "audit";
    one[0].spec_json = R"({"spark":{"type":"service-status-change"},"assertion":{"type":"service-running","params":{"service_name":"wuauserv"}}})";
    CHECK(audit_set_admitted(one));
    one[0].enforcement_mode = "enforce";
    CHECK_FALSE(audit_set_admitted(one));
}

TEST_CASE("audit-only: the admission scope chain survives nesting, unwinding and threads",
          "[guardian][audit_only][security]") {
    static_assert(!std::is_copy_constructible_v<AuditOnlyAdmissionScope>);
    static_assert(!std::is_move_constructible_v<AuditOnlyAdmissionScope>);
    CHECK_FALSE(admitted_without_ticket());
    {
        AuditOnlyAdmissionScope outer(AuditOnlyRoute::kPush, true, true);
        CHECK(admitted_without_ticket());
        {
            AuditOnlyAdmissionScope inner(AuditOnlyRoute::kRuleCreate, false);
            CHECK(AuditOnlyAdmissionScope::current() == &inner);
            CHECK_FALSE(admitted_without_ticket());
        }
        CHECK(AuditOnlyAdmissionScope::current() == &outer);
        // Another thread never sees this thread's scope.
        bool other_sees = true;
        std::thread([&] { other_sees = AuditOnlyAdmissionScope::current() != nullptr; }).join();
        CHECK_FALSE(other_sees);
    }
    CHECK(AuditOnlyAdmissionScope::current() == nullptr);
    // An exception unwinding through a scope restores the predecessor.
    try {
        AuditOnlyAdmissionScope s(AuditOnlyRoute::kBaselineDeploy, true, true);
        throw std::runtime_error("boom");
    } catch (const std::runtime_error&) {
    }
    CHECK(AuditOnlyAdmissionScope::current() == nullptr);
}

TEST_CASE("audit-only: the push fan-out refuses a send set the admission does not cover, and only "
          "when an admission requires it",
          "[guardian][audit_only][security]") {
    std::vector<GuaranteedStateRuleRow> audit(1), mixed(2), none;
    audit[0].rule_id = "a1";
    audit[0].enforcement_mode = "audit";
    audit[0].spec_json = R"({"spark":{"type":"service-status-change"},"assertion":{"type":"service-running","params":{"service_name":"wuauserv"}}})";
    mixed[0] = audit[0];
    mixed[1] = audit[0];
    mixed[1].rule_id = "e1";
    mixed[1].enforcement_mode = "enforce";

    // No scope: every other caller of the fan-out (the MCP twin, the dashboard wrapper, an
    // operator token) is not refused by this check.
    CHECK_FALSE(push_set_refused_by_admission(mixed));
    CHECK_FALSE(push_set_refused_by_admission(none));

    // A scope that does not require every sent rule to be an audit rule changes nothing either.
    {
        AuditOnlyAdmissionScope s(AuditOnlyRoute::kRuleCreate, true, /*require_all_audit=*/false);
        CHECK_FALSE(push_set_refused_by_admission(mixed));
    }
    // The push and deploy scopes: an enforce rule, or nothing at all, is refused; an audit set not.
    AuditOnlyAdmissionScope s(AuditOnlyRoute::kPush, true, /*require_all_audit=*/true);
    CHECK(push_set_refused_by_admission(mixed) == std::optional<std::string>{"e1"});
    CHECK(push_set_refused_by_admission(none));
    CHECK_FALSE(push_set_refused_by_admission(audit));
}

TEST_CASE("audit-only: an unreadable fact admits nothing and is told apart from a ticket",
          "[guardian][audit_only][security]") {
    CHECK_FALSE(admission_unreadable());
    {
        AuditOnlyAdmissionScope scope(AuditOnlyRoute::kPush, AuditFact::kUnreadable, true);
        CHECK(admission_unreadable());
        CHECK_FALSE(admitted_without_ticket());
        CHECK_FALSE(rest_audit_only_admits("supervised", "GuaranteedState", "Push", "POST",
                                           "/api/v1/guaranteed-state/push"));
    }
    AuditOnlyAdmissionScope refused(AuditOnlyRoute::kPush, AuditFact::kNeedsTicket, true);
    CHECK_FALSE(admission_unreadable());
}

TEST_CASE("audit-only: a create that names a rule id a deployed Baseline still lists is not admitted",
          "[guardian][audit_only][security]") {
    const std::unordered_set<std::string> deployed{"gone-rule"};
    CHECK(rule_create_reuses_deployed_id(R"({"rule_id":"gone-rule"})", deployed));
    CHECK_FALSE(rule_create_reuses_deployed_id(R"({"rule_id":"new-rule"})", deployed));
    CHECK(rule_create_reuses_deployed_id("not json", deployed)); // unjudgeable: keeps the ticket
}

TEST_CASE("audit-only: the file-exists shape check refuses on its own, apart from the list",
          "[guardian][audit_only][security]") {
    CHECK(file_path_shape_ok("C:\\Program Files\\Anything\\a.exe"));
    CHECK(file_path_shape_ok("/usr/bin/sudo"));
    for (const char* bad : {"\\\\host\\c$\\x", "//host/share/x", "\\/host/share/x", "C:\\x::$DATA",
                            "C:\\a\\..\\b", "relative\\path", "C:\\a\\nul", "C:\\a\\b.",
                            "%SystemRoot%\\x", "/proc/1/environ", "/dev/null", "/a:b", ""}) {
        INFO(bad);
        CHECK_FALSE(file_path_shape_ok(bad));
    }
}

TEST_CASE("audit-only: a set the builder would send nothing from is not admitted",
          "[guardian][audit_only][security]") {
    std::vector<GuaranteedStateRuleRow> set(1);
    set[0].rule_id = "a1";
    set[0].enforcement_mode = "audit";
    set[0].spec_json = R"({"spark":{"type":"service-status-change"},"assertion":{"type":"service-running","params":{"service_name":"wuauserv"}}})";
    CHECK(audit_set_admitted(set));
    set[0].enabled = false; // the builder drops it: the agents would get nothing
    CHECK(rules_are_audit_only(set));
    CHECK_FALSE(audit_set_admitted(set));
    set[0].enabled = true;
    set[0].spec_json = R"({"assertion":{"type":"service-running","params":{"service_name":"wuauserv"}}})";
    CHECK_FALSE(audit_set_admitted(set)); // no spark: sent, but arms nothing
    set.push_back(set[0]);
    set[1].rule_id = "a2";
    set[1].spec_json = R"({"spark":{"type":"service-status-change"},"assertion":{"type":"service-running","params":{"service_name":"wuauserv"}}})";
    CHECK(audit_set_admitted(set)); // one armable rule is enough
}
