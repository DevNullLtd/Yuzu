// test_guardian_fix_actions_win.cpp - the Windows IFixActions adapter against a
// throwaway HKCU key and a service that does not exist. Empty on other platforms.

#ifdef _WIN32

#include "guardian_fix_actions.hpp"

#include "test_helpers.hpp"

#include <yuzu/agent/spark.hpp>

#include <catch2/catch_test_macros.hpp>

#include <string>

#include <sddl.h> // after windows.h, which the headers above bring in

using namespace yuzu::agent;

namespace {

/// A key of this test run's own, removed on the way out.
struct ScratchKey {
    std::string path{"Software\\YuzuTest\\" +
                     yuzu::test::unique_temp_path("yuzu_test_fix_").filename().string()};
    std::wstring wide() const { return std::wstring(path.begin(), path.end()); } // ASCII
    ~ScratchKey() { RegDeleteTreeW(HKEY_CURRENT_USER, wide().c_str()); }
    [[nodiscard]] bool exists() const {
        HKEY h = nullptr;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, wide().c_str(), 0, KEY_READ, &h) != ERROR_SUCCESS)
            return false;
        RegCloseKey(h);
        return true;
    }
    [[nodiscard]] std::wstring value() const {
        wchar_t buf[64] = {};
        DWORD bytes = sizeof(buf);
        if (RegGetValueW(HKEY_CURRENT_USER, wide().c_str(), L"v", RRF_RT_REG_SZ, nullptr, buf,
                         &bytes) != ERROR_SUCCESS)
            return L"<unread>";
        return buf;
    }
    [[nodiscard]] SparkSpec spec() const {
        return SparkSpec{SparkType::Registry, RegistrySparkParams{"HKCU", path}};
    }
};

RuleAssertion reg_rule(const std::string& type, const std::string& expected) {
    RuleAssertion a;
    a.kind = AssertionKind::RegistryEquals;
    a.rule_id = "r1";
    a.value_name = "v";
    a.value_type = type;
    a.expected_value = expected;
    a.enforce = true;
    return a;
}

RuleAssertion svc_rule(AssertionKind kind) {
    RuleAssertion a;
    a.kind = kind;
    a.rule_id = "s1";
    a.enforce = true;
    return a;
}

} // namespace

TEST_CASE("fix actions: a missing registry key is created, then left alone, then rewritten",
          "[guardian][fix]") {
    const auto actions = make_platform_fix_actions();
    REQUIRE(actions);
    ScratchKey key;
    const auto rule = reg_rule("REG_SZ", "good");

    const FixOutcome created = actions->apply(key.spec(), rule);
    CHECK(created.attempted);
    CHECK(created.success);
    CHECK(created.action == "registry-create");
    CHECK(key.value() == L"good");

    const FixOutcome again = actions->apply(key.spec(), rule);
    CHECK_FALSE(again.attempted);
    CHECK(again.already_compliant);

    const FixOutcome rewritten = actions->apply(key.spec(), reg_rule("REG_SZ", "other"));
    CHECK(rewritten.success);
    CHECK(rewritten.action == "registry-write");
    CHECK(key.value() == L"other");
}

TEST_CASE("fix actions: the gate is asked only for a drifted value, and can refuse the write",
          "[guardian][fix]") {
    ScratchKey key;
    const auto actions = make_platform_fix_actions();
    const auto rule = reg_rule("REG_SZ", "good");
    REQUIRE(actions->apply(key.spec(), rule).success);
    int asked = 0;
    const FixGate refuse = [&asked](const FixObservation& seen) {
        ++asked;
        CHECK(seen.verdict == ComplianceVerdict::Drifted);
        CHECK(seen.detected == "good");
        return false;
    };
    const FixOutcome same = actions->apply(key.spec(), rule, refuse);
    CHECK(same.already_compliant);
    CHECK(asked == 0);
    REQUIRE(same.registry_seen.has_value());
    const FixOutcome refused = actions->apply(key.spec(), reg_rule("REG_SZ", "other"), refuse);
    CHECK(asked == 1);
    CHECK_FALSE(refused.attempted);
    CHECK(actions->apply(key.spec(), rule).already_compliant); // nothing was written
}

TEST_CASE("fix actions: the gate is asked again before each further mutating call",
          "[guardian][fix]") {
    const auto actions = make_platform_fix_actions();
    ScratchKey key; // absent: the create and then the write each ask again
    int asked = 0;
    int allow = 0; ///< asks answered yes before the refusal
    const FixGate gate = [&asked, &allow](const FixObservation&) {
        return ++asked <= allow;
    };
    const auto rule = reg_rule("REG_SZ", "good");

    allow = 1; // withdrawn before the create
    const FixOutcome uncreated = actions->apply(key.spec(), rule, gate);
    CHECK(asked == 2);
    CHECK_FALSE(uncreated.attempted);
    CHECK(uncreated.action.empty());
    CHECK_FALSE(key.exists());

    asked = 0;
    allow = 2; // withdrawn after the create: the key stays, no value is written
    const FixOutcome unwritten = actions->apply(key.spec(), rule, gate);
    CHECK(asked == 3);
    CHECK(unwritten.attempted); // the created key is a change, so it is reported
    CHECK_FALSE(unwritten.success);
    CHECK(unwritten.action == "registry-create");
    CHECK(key.exists());
    CHECK(key.value() == L"<unread>");

    asked = 0;
    allow = 100; // the key is there now: one write on the first handle, one ask
    const FixOutcome written = actions->apply(key.spec(), rule, gate);
    CHECK(asked == 1);
    CHECK(written.success);
    CHECK(key.value() == L"good");

    ScratchKey fresh;
    asked = 0;
    const FixOutcome created = actions->apply(fresh.spec(), rule, gate);
    CHECK(asked == 3);
    CHECK(created.success);
    CHECK(created.action == "registry-create");
    CHECK(fresh.value() == L"good");
}

TEST_CASE("fix actions: a failed first write stays an attempt when the retry is refused",
          "[guardian][fix]") {
    const auto actions = make_platform_fix_actions();
    ScratchKey key;
    const auto rule = reg_rule("REG_SZ", "good");
    REQUIRE(actions->apply(key.spec(), rule).success);
    int asked = 0;
    // The key goes away under the held handle, so the first write fails.
    const FixGate gate = [&asked, &key](const FixObservation&) {
        if (++asked == 1) {
            REQUIRE(RegDeleteKeyW(HKEY_CURRENT_USER, key.wide().c_str()) == ERROR_SUCCESS);
            return true;
        }
        return false;
    };
    const FixOutcome out = actions->apply(key.spec(), reg_rule("REG_SZ", "other"), gate);
    CHECK(asked == 2);
    CHECK(out.attempted);
    CHECK_FALSE(out.success);
    CHECK(out.action == "registry-write");
    CHECK_FALSE(key.exists());
}

TEST_CASE("fix actions: a retry on a key that is still there asks before writing",
          "[guardian][fix]") {
    const auto actions = make_platform_fix_actions();
    ScratchKey key;
    REQUIRE(actions->apply(key.spec(), reg_rule("REG_SZ", "good")).success);
    int asked = 0;
    // The key is replaced under the held handle: the first write fails, the reopen works.
    const FixGate gate = [&asked, &key](const FixObservation&) {
        if (++asked > 1)
            return false;
        REQUIRE(RegDeleteKeyW(HKEY_CURRENT_USER, key.wide().c_str()) == ERROR_SUCCESS);
        struct Closer {
            HKEY h{};
            ~Closer() {
                if (h)
                    RegCloseKey(h);
            }
        } made;
        REQUIRE(RegCreateKeyExW(HKEY_CURRENT_USER, key.wide().c_str(), 0, nullptr,
                                REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, nullptr, &made.h,
                                nullptr) == ERROR_SUCCESS);
        return true;
    };
    const FixOutcome out = actions->apply(key.spec(), reg_rule("REG_SZ", "other"), gate);
    CHECK(asked == 2);
    CHECK(out.attempted);
    CHECK_FALSE(out.success);
    CHECK(out.action == "registry-write");
    CHECK(key.value() == L"<unread>");
}

TEST_CASE("fix actions: a value longer than the first read buffer compares whole",
          "[guardian][fix]") {
    ScratchKey key;
    const auto actions = make_platform_fix_actions();
    const std::string long_value(2000, 'x');
    REQUIRE(actions->apply(key.spec(), reg_rule("REG_SZ", long_value)).success);
    const FixOutcome again = actions->apply(key.spec(), reg_rule("REG_SZ", long_value));
    CHECK(again.already_compliant);
    CHECK(actions->apply(key.spec(), reg_rule("REG_SZ", long_value + "y")).success);
}

TEST_CASE("fix actions: a value that cannot be written creates no key", "[guardian][fix]") {
    const auto actions = make_platform_fix_actions();
    ScratchKey key;
    const FixOutcome out = actions->apply(key.spec(), reg_rule("REG_DWORD", "not-a-number"));
    CHECK(out.attempted);
    CHECK_FALSE(out.success);
    CHECK_FALSE(key.exists());
}

TEST_CASE("fix actions: a key that refuses the write is a failed write, not a create",
          "[guardian][fix]") {
    ScratchKey key;
    const auto actions = make_platform_fix_actions();
    REQUIRE(actions->apply(key.spec(), reg_rule("REG_SZ", "good")).success);
    HKEY h = nullptr;
    REQUIRE(RegOpenKeyExW(HKEY_CURRENT_USER, key.wide().c_str(), 0, WRITE_DAC | READ_CONTROL,
                          &h) == ERROR_SUCCESS);
    const auto set_dacl = [h](const wchar_t* sddl) {
        PSECURITY_DESCRIPTOR sd = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd,
                                                                  nullptr))
            return false;
        const bool ok = RegSetKeySecurity(h, DACL_SECURITY_INFORMATION, sd) == ERROR_SUCCESS;
        LocalFree(sd);
        return ok;
    };
    REQUIRE(set_dacl(L"D:P(A;;KR;;;WD)")); // everyone may only read
    // Gated, as the fix pass calls it: a gate admits only a value it read as drifted.
    int asked = 0;
    const FixGate gate = [&asked](const FixObservation& seen) {
        ++asked;
        return seen.verdict == ComplianceVerdict::Drifted;
    };
    const FixOutcome refused = actions->apply(key.spec(), reg_rule("REG_SZ", "other"), gate);
    CHECK(asked == 1);
    CHECK(set_dacl(L"D:P(A;;KA;;;WD)")); // so the scratch key can be deleted
    RegCloseKey(h);
    CHECK(refused.attempted);
    CHECK_FALSE(refused.success);
    CHECK(refused.action == "registry-write");
}

TEST_CASE("fix actions: an absent service is stopped and cannot be started", "[guardian][fix]") {
    const auto actions = make_platform_fix_actions();
    const SparkSpec spec{SparkType::Service, ServiceSparkParams{"yuzu_test_no_such_service_4f1c"}};

    const FixOutcome start = actions->apply(spec, svc_rule(AssertionKind::ServiceRunning));
    CHECK(start.attempted);
    CHECK_FALSE(start.success);
    CHECK(start.action == "service-start");
    CHECK(start.target_absent);

    const FixOutcome stop = actions->apply(spec, svc_rule(AssertionKind::ServiceStopped));
    CHECK_FALSE(stop.attempted);
    CHECK(stop.already_compliant);
    CHECK_FALSE(stop.target_absent);
}

TEST_CASE("fix actions: nothing but a registry value or a service is written", "[guardian][fix]") {
    const auto actions = make_platform_fix_actions();
    RuleAssertion a;
    a.kind = AssertionKind::FileExists;
    a.enforce = true;
    const FixOutcome out =
        actions->apply(SparkSpec{SparkType::File, FileSparkParams{"C:\\no\\such\\file"}}, a);
    CHECK_FALSE(out.attempted);
}

#endif // _WIN32
