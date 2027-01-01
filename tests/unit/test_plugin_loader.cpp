#include <yuzu/agent/plugin_loader.hpp>
#include <yuzu/agent/updater.hpp> // current_executable_path: required fixtures belong to this build

// Internal helper exposed for unit testing — see header for contract.
#include "../../agents/core/src/plugin_config_sync.hpp"

#include "test_helpers.hpp"

#include "cms_test_fixtures.hpp"
#include "test_getenv.hpp"

#include <catch2/catch_test_macros.hpp>

#include <openssl/bio.h>
// pem.h must come before cms.h so the PEM_*_CMS macros are declared
// (cms.h gates them on OPENSSL_PEM_H).
#include <openssl/pem.h>
#include <openssl/cms.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <cstddef>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>
#include <random>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#ifndef _WIN32
#include <sys/stat.h> // mkfifo (the FIFO allowlist test)
#endif
#ifdef __APPLE__
#include <mach/mach.h>
#include <mach/mach_vm.h> // mach_vm_region: is an address still mapped
#endif

namespace fs = std::filesystem;

namespace {

#ifdef _WIN32
constexpr const char* kPluginExt = ".dll";
#elif defined(__APPLE__)
constexpr const char* kPluginExt = ".dylib";
#else
constexpr const char* kPluginExt = ".so";
#endif

// Fixture libraries are Meson link_depends of yuzu_agent_tests on every host. An
// explicit build root is authoritative; otherwise use the executable's own
// directory. Never recover a missing fixture from an unrelated working tree.
fs::path require_fixture_plugin(std::string_view base_name) {
    fs::path directory;
    if (const auto* build_root = yuzu::test::get_env("MESON_BUILD_ROOT")) {
        REQUIRE(std::string_view{build_root}.size() > 0);
        directory = fs::path{build_root} / "tests";
    } else {
        const auto executable = yuzu::agent::current_executable_path();
        REQUIRE_FALSE(executable.empty());
        directory = executable.parent_path();
    }
    const auto fixture = directory / (std::string{base_name} + kPluginExt);
    INFO("Required compiled fixture: " << fixture.string()
                                       << "; build yuzu_agent_tests and its fixture dependencies");
    REQUIRE(fs::is_regular_file(fixture));
    return fs::absolute(fixture);
}

// ── Code-signing test fixtures ───────────────────────────────────────────────
//
// Generate an in-memory CA + signing leaf at test time (no on-disk fixtures
// to expire / drift) and use OpenSSL CMS_sign to produce the detached PEM
// signature the verifier expects. Returns the temp-dir path holding:
//   * trust-bundle.pem    — the CA cert (verifier trust anchor)
//   * other-trust.pem     — a *different* CA cert (used to test "untrusted")
//   * plugin.bin          — a plugin-shaped file (does not need to be a
//                           valid .so for verifier-only tests)
//   * plugin.bin.sig      — PEM CMS detached sig over plugin.bin
//
// All OpenSSL handles are unique_ptr-owned; an OpenSSL failure inside
// build_signing_fixtures() trips a REQUIRE so the test fails loudly rather
// than producing partial state.

using namespace yuzu::test::cms; // shared CMS signing fixtures

} // namespace

TEST_CASE("PluginLoader returns empty result for nonexistent directory", "[plugin_loader]") {
    auto result = yuzu::agent::PluginLoader::scan("/nonexistent/path");
    REQUIRE(result.loaded.empty());
    REQUIRE(result.errors.empty());
}

TEST_CASE("PluginLoader returns empty result for empty directory", "[plugin_loader]") {
    auto tmp = yuzu::test::unique_temp_path("yuzu_test_empty_plugins_");
    fs::create_directories(tmp);

    auto result = yuzu::agent::PluginLoader::scan(tmp);
    REQUIRE(result.loaded.empty());
    REQUIRE(result.errors.empty());

    fs::remove(tmp);
}

// ── #453 reserved-name namespace ─────────────────────────────────────────────

TEST_CASE("is_reserved_plugin_name matches the reserved set", "[plugin_loader][reserved_name]") {
    using yuzu::agent::is_reserved_plugin_name;

    REQUIRE(is_reserved_plugin_name("__guard__"));
    REQUIRE(is_reserved_plugin_name("__system__"));
    REQUIRE(is_reserved_plugin_name("__update__"));

    // Match must be exact (case-sensitive, no substring / prefix relaxation).
    REQUIRE_FALSE(is_reserved_plugin_name(""));
    REQUIRE_FALSE(is_reserved_plugin_name("example"));
    REQUIRE_FALSE(is_reserved_plugin_name("__GUARD__"));
    REQUIRE_FALSE(is_reserved_plugin_name("__guard"));
    REQUIRE_FALSE(is_reserved_plugin_name("_guard_"));
    REQUIRE_FALSE(is_reserved_plugin_name("x__guard__"));
    REQUIRE_FALSE(is_reserved_plugin_name("__guard__ "));
}

TEST_CASE("kReservedPluginNames covers the exact reserved set",
          "[plugin_loader][reserved_name]") {
    // Sanity-check the exact namespace. If a new reserved name is added,
    // this test is the deliberate trip-wire reminding authors to update
    // docs/cpp-conventions.md and docs/user-manual/metrics.md (the
    // reserved_name rejection-reason row) to match.
    REQUIRE(yuzu::agent::kReservedPluginNames.size() == 7);
    REQUIRE(yuzu::agent::kReservedPluginNames[0] == "__guard__");
    REQUIRE(yuzu::agent::kReservedPluginNames[1] == "__system__");
    REQUIRE(yuzu::agent::kReservedPluginNames[2] == "__update__");
    REQUIRE(yuzu::agent::kReservedPluginNames[3] == "__guardian_journal__");
    REQUIRE(yuzu::agent::kReservedPluginNames[4] == "__guardian__");
    REQUIRE(yuzu::agent::kReservedPluginNames[5] == "__sync__");
    REQUIRE(yuzu::agent::kReservedPluginNames[6] == "__bridge__");
}

TEST_CASE("agent-internal kv_store namespaces are reserved plugin names",
          "[plugin_loader][reserved_name]") {
    // #2303 C2 + sec-M/sec-L. yuzu_ctx_storage_* keys KvStore by the plugin's
    // own declared name, on the SAME kv_store connection these subsystems use.
    // A native plugin able to claim one of these names could read, delete, or
    // FORGE the state the subsystem loads as authoritative - Guardian rule
    // state, the arm/disarm audit journal, or the daily-sync scheduler state.
    // Each name is otherwise well-formed, so is_valid_plugin_name alone does
    // NOT stop it - only the reserved-name check does. Both halves are asserted.
    for (const auto* ns :
         {"__guardian_journal__", "__guardian__", "__sync__", "__bridge__"}) {
        INFO("namespace: " << ns);
        REQUIRE(yuzu::agent::is_valid_plugin_name(ns)); // well-formed identifier
        REQUIRE(yuzu::agent::is_reserved_plugin_name(ns)); // ...but reserved
    }

    // Near-miss discipline (same as __guard__): exact, case-sensitive match only.
    REQUIRE_FALSE(yuzu::agent::is_reserved_plugin_name("__GUARDIAN__"));
    REQUIRE_FALSE(yuzu::agent::is_reserved_plugin_name("__guardian_"));
    REQUIRE_FALSE(yuzu::agent::is_reserved_plugin_name("x__guardian__"));
    REQUIRE_FALSE(yuzu::agent::is_reserved_plugin_name("__sync"));
    REQUIRE_FALSE(yuzu::agent::is_reserved_plugin_name("__SYNC__"));
    // __guardian__ and __guardian_journal__ are DISTINCT reserved names, not a
    // prefix match - claiming one must not be read as claiming the other.
    REQUIRE(yuzu::agent::is_reserved_plugin_name("__guardian__"));
    REQUIRE(yuzu::agent::is_reserved_plugin_name("__guardian_journal__"));
}

// ── #822 plugin-name validation ──────────────────────────────────────────────

TEST_CASE("is_valid_plugin_name accepts well-formed identifiers",
          "[plugin_loader][name_validation]") {
    using yuzu::agent::is_valid_plugin_name;

    REQUIRE(is_valid_plugin_name("example"));
    REQUIRE(is_valid_plugin_name("inventory_scan"));
    REQUIRE(is_valid_plugin_name("plugin42"));
    REQUIRE(is_valid_plugin_name("_leading_underscore"));
    REQUIRE(is_valid_plugin_name("CamelCase"));
    REQUIRE(is_valid_plugin_name("ALLCAPS"));

    // Reserved names are themselves valid identifiers — the charset check
    // passes them through; is_reserved_plugin_name is what rejects them.
    REQUIRE(is_valid_plugin_name("__guard__"));
    REQUIRE(is_valid_plugin_name("__system__"));
    REQUIRE(is_valid_plugin_name("__update__"));

    // Exactly at the length bound is allowed.
    REQUIRE(is_valid_plugin_name(std::string(yuzu::agent::kMaxPluginNameLen, 'a')));
}

TEST_CASE("is_valid_plugin_name rejects malformed names",
          "[plugin_loader][name_validation]") {
    using yuzu::agent::is_valid_plugin_name;

    // Empty / over-length.
    REQUIRE_FALSE(is_valid_plugin_name(""));
    REQUIRE_FALSE(is_valid_plugin_name(std::string(yuzu::agent::kMaxPluginNameLen + 1, 'a')));

    // Characters outside [A-Za-z0-9_].
    REQUIRE_FALSE(is_valid_plugin_name("has space"));
    REQUIRE_FALSE(is_valid_plugin_name("has-hyphen"));
    REQUIRE_FALSE(is_valid_plugin_name("has.dot"));
    REQUIRE_FALSE(is_valid_plugin_name("path/separator"));
    REQUIRE_FALSE(is_valid_plugin_name("pipe|delimited")); // server splits output on '|'
    REQUIRE_FALSE(is_valid_plugin_name("bang!"));

    // Control / embedded bytes that would diverge a std::string_view check
    // from a downstream C-string consumer, or forge a log line (#822). The NUL
    // case is sized explicitly so the view spans past the embedded NUL.
    REQUIRE_FALSE(is_valid_plugin_name(std::string_view{"nul\0byte", 8}));
    REQUIRE_FALSE(is_valid_plugin_name("line\nfeed"));
    REQUIRE_FALSE(is_valid_plugin_name("tab\tstop"));

    // Non-ASCII high bytes (negative char on signed-char platforms — the
    // hand-rolled range test must reject these without invoking isalnum UB).
    REQUIRE_FALSE(is_valid_plugin_name("emoji\xF0\x9F\x98\x80"));
    REQUIRE_FALSE(is_valid_plugin_name(std::string_view{"\xFF\xFE", 2}));
}

// ── Code-signing tests (#80) ─────────────────────────────────────────────────

TEST_CASE("verify_plugin_signature accepts a valid CMS signature", "[plugin_loader][signing]") {
    auto fx = build_signing_fixtures();
    auto err = yuzu::agent::verify_plugin_signature(fx.artifact_file, fx.trust_bundle);
    INFO(err.value_or(""));
    REQUIRE_FALSE(err.has_value());
}

TEST_CASE("verify_plugin_signature reports kSignatureMissingReason when sig absent",
          "[plugin_loader][signing]") {
    auto fx = build_signing_fixtures();
    fs::remove(fx.sig_file);
    auto err = yuzu::agent::verify_plugin_signature(fx.artifact_file, fx.trust_bundle);
    REQUIRE(err.has_value());
    REQUIRE(err->starts_with(yuzu::agent::kSignatureMissingReason));
}

TEST_CASE("verify_plugin_signature rejects a tampered plugin file", "[plugin_loader][signing]") {
    auto fx = build_signing_fixtures();
    // Append a byte after signing — invalidates the digest.
    {
        std::ofstream pf(fx.artifact_file, std::ios::binary | std::ios::app);
        pf << 'X';
    }
    auto err = yuzu::agent::verify_plugin_signature(fx.artifact_file, fx.trust_bundle);
    REQUIRE(err.has_value());
    // Tampered content fails the digest check, which OpenSSL surfaces as a
    // CMS-level error — kSignatureInvalidReason is the right bucket.
    REQUIRE(err->starts_with(yuzu::agent::kSignatureInvalidReason));
}

TEST_CASE("verify_plugin_signature rejects when chain does not anchor in bundle",
          "[plugin_loader][signing]") {
    auto fx = build_signing_fixtures();
    auto err = yuzu::agent::verify_plugin_signature(fx.artifact_file, fx.other_trust_bundle);
    REQUIRE(err.has_value());
    REQUIRE(err->starts_with(yuzu::agent::kSignatureUntrustedReason));
}

TEST_CASE("verify_plugin_signature rejects when trust bundle is unreadable",
          "[plugin_loader][signing]") {
    auto fx = build_signing_fixtures();
    auto err = yuzu::agent::verify_plugin_signature(fx.artifact_file, fx.dir / "does-not-exist.pem");
    REQUIRE(err.has_value());
    // #5249 gave the verifier a separate kBundleUnreadable kind; the plugin
    // loader deliberately keeps reporting it as an untrusted-chain refusal (its
    // reason set is unchanged), with the bundle fault named in the detail.
    REQUIRE(err->starts_with(yuzu::agent::kSignatureUntrustedReason));
    CHECK(err->find("not found") != std::string::npos);
}

TEST_CASE("verify_plugin_signature rejects malformed PEM in sig file", "[plugin_loader][signing]") {
    auto fx = build_signing_fixtures();
    {
        std::ofstream sigf(fx.sig_file, std::ios::binary | std::ios::trunc);
        sigf << "not a pem\n";
    }
    auto err = yuzu::agent::verify_plugin_signature(fx.artifact_file, fx.trust_bundle);
    REQUIRE(err.has_value());
    REQUIRE(err->starts_with(yuzu::agent::kSignatureInvalidReason));
}

TEST_CASE("verify_plugin_signature rejects a leaf without codeSigning EKU",
          "[plugin_loader][signing]") {
    // Governance hardening round 1 negative coverage for sec-LOW-2 / UP-8:
    // a leaf signed by a CA in the bundle but lacking EKU=codeSigning
    // (e.g. a sibling mTLS server cert from the same internal CA) MUST
    // be rejected. Without X509_PURPOSE_CODE_SIGN on the trust store,
    // any leaf chaining to the trust anchor would pass — turning a
    // single PKI into a plugin-signing authority across all its issued
    // certs.
    auto fx = build_signing_fixtures();

    // Re-mint a leaf chained to the SAME CA but with EKU=serverAuth
    // (TLS server) instead of codeSigning. Re-sign the plugin file with it.
    auto ca_key = generate_ec_key();
    auto ca_cert = mint_cert(ca_key.get(), ca_key.get(), nullptr, "Yuzu Test CA EKU", true);
    auto srv_leaf_key = generate_ec_key();
    auto srv_leaf = mint_cert_eku(srv_leaf_key.get(), ca_key.get(), ca_cert.get(),
                                  "TLS server (not a code signer)", "serverAuth");

    // Replace the trust bundle with the new CA, replace the .sig with
    // one minted by the serverAuth leaf.
    write_pem_cert(fx.trust_bundle, ca_cert.get());
    write_cms_signature(fx.sig_file, fx.artifact_file, srv_leaf.get(), srv_leaf_key.get());

    auto err = yuzu::agent::verify_plugin_signature(fx.artifact_file, fx.trust_bundle);
    REQUIRE(err.has_value());
    // Chain is technically valid (CA issued the leaf), but the EKU
    // gate rejects it — surfaces as untrusted-chain via the
    // X509-error classifier.
    REQUIRE(err->starts_with(yuzu::agent::kSignatureUntrustedReason));
}

TEST_CASE("PluginSigningPolicy::enabled flips with bundle path", "[plugin_loader][signing]") {
    yuzu::agent::PluginSigningPolicy off{};
    REQUIRE_FALSE(off.enabled());
    yuzu::agent::PluginSigningPolicy on{"/some/path.pem", false};
    REQUIRE(on.enabled());
}

TEST_CASE("PluginLoader::scan with require_signature on rejects unsigned plugin files",
          "[plugin_loader][signing]") {
    auto fx = build_signing_fixtures();
    auto plugin_dir = fx.dir / "plugins";
    fs::create_directories(plugin_dir);

    // Place an extension-correct file with no .sig sibling. require=true
    // means scan() must reject it before dlopen.
    auto plugin_path = plugin_dir / (std::string{"unsigned"} + kPluginExt);
    {
        std::ofstream pf(plugin_path, std::ios::binary);
        pf << "fake plugin bytes";
    }

    yuzu::agent::PluginSigningPolicy policy{fx.trust_bundle, /*require_signature=*/true};
    auto result = yuzu::agent::PluginLoader::scan(plugin_dir, {}, policy);
    REQUIRE(result.loaded.empty());
    REQUIRE(result.errors.size() == 1);
    REQUIRE(result.errors.front().reason.starts_with(yuzu::agent::kSignatureMissingReason));
}

TEST_CASE("PluginLoader rejects a plugin declaring a reserved name",
          "[plugin_loader][reserved_name][contract-plugin-reserved-name]") {
    // Contract: docs/cpp-conventions.md, "Reserved plugin names". The scan
    // rejects the reserved dispatch identity while retaining an ordinary
    // plugin from the SAME directory; an empty scan or reject-all cannot pass.
    const auto fixture = require_fixture_plugin("reserved_name_fixture_plugin");
    const auto control = require_fixture_plugin("abi3_fixture_plugin");
    yuzu::test::TempDir tmp{"yuzu_test_reserved_plugin_"};
    fs::create_directories(tmp.path);
    const auto staged = tmp.path / fixture.filename();
    const auto staged_control = tmp.path / control.filename();
    std::error_code ec;
    fs::copy_file(fixture, staged, fs::copy_options::overwrite_existing, ec);
    REQUIRE_FALSE(ec);
    fs::copy_file(control, staged_control, fs::copy_options::overwrite_existing, ec);
    REQUIRE_FALSE(ec);

    // Prove that both inputs are real loadable plugins with the intended ABI
    // identities. A corrupt shared library or a misbuilt fixture must not be
    // mistaken for successful reserved-name enforcement. These direct handles
    // close before scan(); scan owns and releases its own accepted handle.
    {
        auto reserved = yuzu::agent::PluginHandle::load(staged);
        REQUIRE(reserved.has_value());
        REQUIRE(reserved->descriptor() != nullptr);
        REQUIRE(reserved->descriptor()->name != nullptr);
        REQUIRE(std::string_view{reserved->descriptor()->name} == "__guard__");
        auto ordinary = yuzu::agent::PluginHandle::load(staged_control);
        REQUIRE(ordinary.has_value());
        REQUIRE(ordinary->descriptor() != nullptr);
        REQUIRE(ordinary->descriptor()->name != nullptr);
        REQUIRE(std::string_view{ordinary->descriptor()->name} == "abi3_fixture");
        REQUIRE(ordinary->descriptor()->abi_version == 3);
    }

    auto result = yuzu::agent::PluginLoader::scan(tmp.path);
    // No reserved dispatch candidate escapes, and the ordinary plugin remains
    // functional through the real ABI entry point (the frozen fixture needs no context).
    REQUIRE(result.loaded.size() == 1);
    const auto* accepted = result.loaded.front().descriptor();
    REQUIRE(accepted != nullptr);
    REQUIRE(accepted->name != nullptr);
    REQUIRE(std::string_view{accepted->name} == "abi3_fixture");
    REQUIRE(accepted->execute != nullptr);
    CHECK(accepted->execute(nullptr, "ping", nullptr, 0) == 0);
    CHECK(accepted->execute(nullptr, "unknown-action", nullptr, 0) != 0);
    REQUIRE(result.errors.size() == 1);
    const auto& err = result.errors.front();
    CHECK(err.path == staged.string());
    CHECK(err.reason == "reserved plugin name: '__guard__'");
}

TEST_CASE("PluginLoader rejects a second file declaring an already-loaded name",
          "[plugin_loader][duplicate_name][contract-plugin-duplicate-name]") {
    // Contract: plugin_loader.hpp, kDuplicateNameReason. Deduplication is by
    // declared identity, not a limit of one plugin per directory. Require a
    // distinct, executable control so rejecting everything after the first
    // candidate cannot masquerade as correct duplicate-name enforcement.
    const auto fixture = require_fixture_plugin("abi3_fixture_plugin");
    const auto control = require_fixture_plugin("abi4_declared_fixture_plugin");
    yuzu::test::TempDir tmp{"yuzu_test_dup_plugin_"};
    fs::create_directories(tmp.path);
    const auto a = tmp.path / (std::string{"aaa_"} + fixture.filename().string());
    const auto z = tmp.path / (std::string{"zzz_"} + fixture.filename().string());
    const auto staged_control = tmp.path / control.filename();
    std::error_code ec;
    fs::copy_file(fixture, a, fs::copy_options::overwrite_existing, ec);
    REQUIRE_FALSE(ec);
    fs::copy_file(fixture, z, fs::copy_options::overwrite_existing, ec);
    REQUIRE_FALSE(ec);
    fs::copy_file(control, staged_control, fs::copy_options::overwrite_existing, ec);
    REQUIRE_FALSE(ec);

    // Independently prove both duplicate inputs and the distinct control are
    // loadable with their intended identities. These handles close before the
    // scan; scan's accepted handles close before TempDir removes the libraries.
    for (const auto& path : {a, z}) {
        auto plugin = yuzu::agent::PluginHandle::load(path);
        REQUIRE(plugin.has_value());
        REQUIRE(plugin->descriptor() != nullptr);
        REQUIRE(plugin->descriptor()->name != nullptr);
        REQUIRE(std::string_view{plugin->descriptor()->name} == "abi3_fixture");
        REQUIRE(plugin->descriptor()->abi_version == 3);
    }
    {
        auto plugin = yuzu::agent::PluginHandle::load(staged_control);
        REQUIRE(plugin.has_value());
        REQUIRE(plugin->descriptor() != nullptr);
        REQUIRE(plugin->descriptor()->name != nullptr);
        REQUIRE(std::string_view{plugin->descriptor()->name} == "abi4_declared_fixture");
        REQUIRE(plugin->descriptor()->abi_version == YUZU_PLUGIN_ABI_VERSION);
    }

    auto result = yuzu::agent::PluginLoader::scan(tmp.path);
    REQUIRE(result.loaded.size() == 2);
    std::size_t duplicate_identity_count = 0;
    std::size_t control_identity_count = 0;
    for (const auto& plugin : result.loaded) {
        const auto* descriptor = plugin.descriptor();
        REQUIRE(descriptor != nullptr);
        REQUIRE(descriptor->name != nullptr);
        REQUIRE(descriptor->execute != nullptr);
        const std::string_view name{descriptor->name};
        if (name == "abi3_fixture") {
            ++duplicate_identity_count;
            CHECK(descriptor->execute(nullptr, "ping", nullptr, 0) == 0);
        } else if (name == "abi4_declared_fixture") {
            ++control_identity_count;
            CHECK(descriptor->execute(nullptr, "scan", nullptr, 0) == 0);
        }
        CHECK(descriptor->execute(nullptr, "unknown-action", nullptr, 0) != 0);
    }
    CHECK(duplicate_identity_count == 1);
    CHECK(control_identity_count == 1);

    // Exactly one duplicate loses the name; directory-walk order decides
    // which. Do not compare loaded paths: Linux uses a pinned /proc/self/fd path.
    REQUIRE(result.errors.size() == 1);
    const auto& err = result.errors.front();
    CHECK((err.path == a.string() || err.path == z.string()));
    CHECK(err.reason == "duplicate plugin name: 'abi3_fixture'");
}

TEST_CASE("PluginLoader rejects a plugin declaring an invalid name",
          "[plugin_loader][name_validation]") {
    const auto fixture = require_fixture_plugin("invalid_name_fixture_plugin");

    // Scan an isolated copy so the result reflects only this fixture (mirrors
    // the reserved-name behavioral test above).
    yuzu::test::TempDir tmp{"yuzu_test_invalid_name_plugin_"};
    fs::create_directories(tmp.path);
    const auto staged = tmp.path / fixture.filename();
    std::error_code ec;
    fs::copy_file(fixture, staged, fs::copy_options::overwrite_existing, ec);
    REQUIRE_FALSE(ec);

    auto result = yuzu::agent::PluginLoader::scan(tmp.path);

    // A malformed name must not yield a loaded plugin...
    REQUIRE(result.loaded.empty());
    // ...and must surface as a single error tagged with the stable reason so
    // the agent metric can categorise it. The reason is exactly kInvalidNameReason
    // with no suffix — the raw (attacker-controlled) name is deliberately not
    // echoed (#822).
    REQUIRE(result.errors.size() == 1);
    const auto& err = result.errors.front();
    REQUIRE(err.path == staged.string());
    REQUIRE(err.reason == yuzu::agent::kInvalidNameReason);
}

TEST_CASE("PluginLoader rejects a stale plugin declaring the retired pre-rename name",
          "[plugin_loader][retired_name]") {
    const auto fixture = require_fixture_plugin("retired_name_fixture_plugin");

    // Scan an isolated copy so the result reflects only this fixture. `tmp` is declared before
    // `result`, so the dlopen handle is released before the directory is removed.
    yuzu::test::TempDir tmp{"yuzu_test_retired_plugin_"};
    fs::create_directories(tmp.path);
    const auto staged = tmp.path / fixture.filename();
    std::error_code ec;
    fs::copy_file(fixture, staged, fs::copy_options::overwrite_existing, ec);
    REQUIRE_FALSE(ec);

    auto result = yuzu::agent::PluginLoader::scan(tmp.path);

    // The stale plugin must not reach the dispatcher...
    REQUIRE(result.loaded.empty());
    // ...and must surface as one error under the stable reason prefix that the agent metric
    // (reason="retired_name") and the OTA adoption deferral both key on.
    REQUIRE(result.errors.size() == 1);
    const auto& err = result.errors.front();
    CHECK(err.path == staged.string());
    REQUIRE(err.reason.starts_with(yuzu::agent::kRetiredNameReason));
    CHECK(err.reason.find("tar") != std::string::npos);
    // Rejected as retired, not as reserved: that list doubles as the KV-namespace contract.
    CHECK_FALSE(yuzu::agent::is_reserved_plugin_name("tar"));
}

TEST_CASE("defer_legacy_echo_adoption holds adoption only while the retired plugin has no successor",
          "[plugin_loader][retired_name]") {
    using yuzu::agent::LoadError;
    const std::vector<LoadError> retired{
        {"/p/tar.so", std::string{yuzu::agent::kRetiredNameReason} + ": tar"}};
    const std::vector<LoadError> reserved_only{
        {"/p/x.so", std::string{yuzu::agent::kReservedNameReason} + ": __guard__"}};
    const std::vector<std::string_view> none;
    const std::vector<std::string_view> echo{"echo", "other"};

    // Only the retired tar plugin is installed: the history must stay under tar.db.
    CHECK(yuzu::agent::defer_legacy_echo_adoption(retired, none));
    // The renamed plugin loaded beside the stale one: adopt.
    CHECK_FALSE(yuzu::agent::defer_legacy_echo_adoption(retired, echo));
    // No retired plugin (any other rejection, or none): adopt as before.
    CHECK_FALSE(yuzu::agent::defer_legacy_echo_adoption(reserved_only, none));
    CHECK_FALSE(yuzu::agent::defer_legacy_echo_adoption({}, none));

    // A stale tar plugin refused BEFORE dlopen (allowlist or signature) never reaches the
    // retired-name check, so its reason is the earlier one; its file stem still marks it.
    const std::vector<LoadError> tar_allowlist{{"/p/tar.so", "not in plugin allowlist"}};
    const std::vector<LoadError> tar_dll_signature{
        {"/p/tar.dll", std::string{yuzu::agent::kSignatureMissingReason}}};
    const std::vector<LoadError> other_allowlist{{"/p/other.so", "not in plugin allowlist"}};
    CHECK(yuzu::agent::defer_legacy_echo_adoption(tar_allowlist, none));
    CHECK(yuzu::agent::defer_legacy_echo_adoption(tar_dll_signature, none));
    CHECK_FALSE(yuzu::agent::defer_legacy_echo_adoption(tar_allowlist, echo));
    CHECK_FALSE(yuzu::agent::defer_legacy_echo_adoption(other_allowlist, none));
    // A case-renamed stale file (TAR.dll, Tar.dylib) is the same retired plugin.
    const std::vector<LoadError> upper_stem{{"/p/TAR.dll", "not in plugin allowlist"}};
    const std::vector<LoadError> mixed_stem{
        {"/p/Tar.dylib", std::string{yuzu::agent::kSignatureMissingReason}}};
    CHECK(yuzu::agent::defer_legacy_echo_adoption(upper_stem, none));
    CHECK(yuzu::agent::defer_legacy_echo_adoption(mixed_stem, none));
    CHECK_FALSE(yuzu::agent::defer_legacy_echo_adoption(upper_stem, echo));
}

TEST_CASE("defer_legacy_echo_adoption sees a stale tar plugin the allowlist refused before dlopen",
          "[plugin_loader][retired_name]") {
    // The allowlist miss happens before the file is opened as a library, so plain bytes under the
    // right filename are enough; no fixture plugin is needed.
    yuzu::test::TempDir tmp{"yuzu_test_retired_allowlist_"};
    fs::create_directories(tmp.path);
    {
        std::ofstream pf(tmp.path / (std::string{"tar"} + kPluginExt), std::ios::binary);
        pf << "stale tar plugin bytes";
    }
    auto result = yuzu::agent::PluginLoader::scan(
        tmp.path, {{std::string{"other"} + kPluginExt, std::string(64, '0')}});

    REQUIRE(result.loaded.empty());
    REQUIRE(result.errors.size() == 1);
    CHECK(result.errors.front().reason == "not in plugin allowlist");
    CHECK(fs::path{result.errors.front().path}.stem() == "tar");
    const std::vector<std::string_view> none;
    CHECK(yuzu::agent::defer_legacy_echo_adoption(result.errors, none));
}

// ─── WP13 / F52: a configured allowlist must never fail open ─────────────────

namespace {
void write_allowlist(const fs::path& p, const std::string& body) {
    std::ofstream f(p, std::ios::binary);
    f << body;
}
} // namespace

TEST_CASE("load_plugin_allowlist: unconfigured is distinct from configured-but-unusable",
          "[plugin_loader][allowlist][f52]") {
    using yuzu::agent::AllowlistStatus;
    yuzu::test::TempDir tmp{"yuzu_test_allowlist_"};
    fs::create_directories(tmp.path);

    CHECK(yuzu::agent::load_plugin_allowlist({}).status == AllowlistStatus::NotConfigured);
    CHECK(yuzu::agent::load_plugin_allowlist(tmp.path / "absent.txt").status ==
          AllowlistStatus::Missing);
    // A directory is not a readable allowlist file.
    CHECK(yuzu::agent::load_plugin_allowlist(tmp.path).status == AllowlistStatus::Unreadable);

    write_allowlist(tmp.path / "empty.txt", "");
    CHECK(yuzu::agent::load_plugin_allowlist(tmp.path / "empty.txt").status ==
          AllowlistStatus::NoValidEntries);
    write_allowlist(tmp.path / "comments.txt", "# only a comment\n\n# another\n");
    CHECK(yuzu::agent::load_plugin_allowlist(tmp.path / "comments.txt").status ==
          AllowlistStatus::NoValidEntries);
    write_allowlist(tmp.path / "bad.txt", "loneword\n");
    CHECK(yuzu::agent::load_plugin_allowlist(tmp.path / "bad.txt").status ==
          AllowlistStatus::NoValidEntries);

    write_allowlist(tmp.path / "ok.txt", "# c\n" + std::string(64, 'A') + "  /x/y/foo.so\nloneword\n");
    auto ok = yuzu::agent::load_plugin_allowlist(tmp.path / "ok.txt");
    REQUIRE(ok.status == AllowlistStatus::Loaded);
    REQUIRE(ok.entries.size() == 1);
    CHECK(ok.entries.at("foo.so") == std::string(64, 'a'));
}

TEST_CASE("load_plugin_allowlist: wrong-format content is NoValidEntries, a BOM does not eat "
          "the first entry (UP1)",
          "[plugin_loader][allowlist][f52]") {
    using yuzu::agent::AllowlistStatus;
    yuzu::test::TempDir tmp{"yuzu_test_allowlist_shape_"};
    fs::create_directories(tmp.path);
    const std::string h(64, 'c');

    // Junk that has two tokens per line but is not a sha256 must refuse.
    write_allowlist(tmp.path / "md5.txt", "d41d8cd98f00b204e9800998ecf8427e  foo.so\n");
    CHECK(yuzu::agent::load_plugin_allowlist(tmp.path / "md5.txt").status ==
          AllowlistStatus::NoValidEntries);
    write_allowlist(tmp.path / "words.txt", "plugin foo.so\nanother bar.so\n");
    CHECK(yuzu::agent::load_plugin_allowlist(tmp.path / "words.txt").status ==
          AllowlistStatus::NoValidEntries);
    write_allowlist(tmp.path / "nonhex.txt", std::string(64, 'z') + "  foo.so\n");
    CHECK(yuzu::agent::load_plugin_allowlist(tmp.path / "nonhex.txt").status ==
          AllowlistStatus::NoValidEntries);

    // UTF-8 BOM before the first entry: the entry must survive.
    write_allowlist(tmp.path / "bom.txt", std::string("\xEF\xBB\xBF") + h + "  first.so\n" + h + "  second.so\n");
    auto bom = yuzu::agent::load_plugin_allowlist(tmp.path / "bom.txt");
    REQUIRE(bom.status == AllowlistStatus::Loaded);
    CHECK(bom.entries.count("first.so") == 1);
    CHECK(bom.entries.count("second.so") == 1);

    // CRLF and sha256sum binary-mode '*' marker.
    write_allowlist(tmp.path / "crlf.txt", h + " *bin.so\r\n");
    auto crlf = yuzu::agent::load_plugin_allowlist(tmp.path / "crlf.txt");
    REQUIRE(crlf.status == AllowlistStatus::Loaded);
    CHECK(crlf.entries.count("bin.so") == 1);
}

#ifndef _WIN32
TEST_CASE("load_plugin_allowlist: an unreadable file is Unreadable, not empty",
          "[plugin_loader][allowlist][f52]") {
    yuzu::test::TempDir tmp{"yuzu_test_allowlist_perm_"};
    fs::create_directories(tmp.path);
    const auto f = tmp.path / "locked.txt";
    write_allowlist(f, std::string(64, 'a') + " foo.so\n");
    fs::permissions(f, fs::perms::none);
    std::ifstream probe(f);
    if (probe) {
        SKIP("running with privileges that bypass file modes (root)");
    }
    CHECK(yuzu::agent::load_plugin_allowlist(f).status == yuzu::agent::AllowlistStatus::Unreadable);
    fs::permissions(f, fs::perms::owner_all);
}
#endif

#ifndef _WIN32
TEST_CASE("load_plugin_allowlist: a FIFO is Unreadable and is never opened (no hang) (F5)",
          "[plugin_loader][allowlist][f52]") {
    yuzu::test::TempDir tmp{"yuzu_test_allowlist_fifo_"};
    fs::create_directories(tmp.path);
    const auto fifo = tmp.path / "allow.fifo";
    REQUIRE(::mkfifo(fifo.c_str(), 0600) == 0);
    // Opening a FIFO for read with no writer blocks forever; the loader must refuse it from the
    // stat result alone.
    CHECK(yuzu::agent::load_plugin_allowlist(fifo).status ==
          yuzu::agent::AllowlistStatus::Unreadable);
}
#endif

#ifdef __linux__
TEST_CASE("load_plugin_allowlist: a read error mid-file is Unreadable, not a short allowlist (F5)",
          "[plugin_loader][allowlist][f52]") {
    // /proc/self/mem is a regular file that opens but fails every read at offset 0 with EIO,
    // which sets badbit: the f.bad() branch. A truncated map must not enforce as if complete.
    std::ifstream probe("/proc/self/mem");
    std::string x;
    if (!probe || std::getline(probe, x) || !probe.bad())
        SKIP("this host does not fail reads of /proc/self/mem with a stream error");
    CHECK(yuzu::agent::load_plugin_allowlist("/proc/self/mem").status ==
          yuzu::agent::AllowlistStatus::Unreadable);
}
#endif

TEST_CASE("evaluate_allowlist_startup refuses every configured-but-unusable allowlist",
          "[plugin_loader][allowlist][f52]") {
    using yuzu::agent::AllowlistStatus;
    yuzu::agent::PluginAllowlistLoad load;

    // Unconfigured: proceed, whatever the load said.
    CHECK_FALSE(yuzu::agent::evaluate_allowlist_startup({}, load).has_value());

    const fs::path configured{"/etc/yuzu/plugins.allow"};
    for (auto st : {AllowlistStatus::Missing, AllowlistStatus::Unreadable,
                    AllowlistStatus::NoValidEntries, AllowlistStatus::NotConfigured}) {
        load.status = st;
        auto r = yuzu::agent::evaluate_allowlist_startup(configured, load);
        INFO("status " << static_cast<int>(st));
        REQUIRE(r.has_value());
        CHECK(r->find("/etc/yuzu/plugins.allow") != std::string::npos);
    }
    // Loaded but somehow empty must still refuse.
    load.status = AllowlistStatus::Loaded;
    CHECK(yuzu::agent::evaluate_allowlist_startup(configured, load).has_value());

    load.entries["a.so"] = std::string(64, '0');
    CHECK_FALSE(yuzu::agent::evaluate_allowlist_startup(configured, load).has_value());
}

TEST_CASE("PluginLoader::scan with allowlist_required and no entries loads nothing",
          "[plugin_loader][allowlist][f52]") {
    // Plain bytes suffice: the refusal happens before dlopen.
    yuzu::test::TempDir tmp{"yuzu_test_allowlist_required_"};
    fs::create_directories(tmp.path);
    {
        std::ofstream pf(tmp.path / (std::string{"anything"} + kPluginExt), std::ios::binary);
        pf << "bytes";
    }
    auto result = yuzu::agent::PluginLoader::scan(tmp.path, {}, {}, /*allowlist_required=*/true);
    REQUIRE(result.loaded.empty());
    REQUIRE(result.errors.size() == 1);
    CHECK(result.errors.front().reason == "not in plugin allowlist");
}

// ─── Plugin config-sync (covers agent.cpp post-load sync invariant) ─────────
//
// The fix at agent.cpp ~line 564 (sync_master_config_to_plugins) is the
// only thing that makes agent_actions::info return a populated
// `agent.plugins.count` instead of `(not set)`. A regression — the loop
// silently dropped or restricted to a key subset — would not crash, log,
// or fail any other test. These cases pin the invariant directly.
//
// We exercise the helper through its templated public surface with a
// FakeCtx stub so the test has no dependency on the (anonymous-namespace)
// PluginContextImpl from agent.cpp.

namespace {

struct FakeCtx {
    std::unordered_map<std::string, std::string> config;
};

} // namespace

TEST_CASE("sync_master_config_to_plugins copies every master key into every plugin",
          "[agent][config_sync]") {
    std::unordered_map<std::string, std::string> master = {
        {"agent.id", "abc"},
        {"agent.plugins.count", "3"},
        {"agent.modules.count", "5"},
        {"agent.plugins.0.name", "os_info"},
        {"agent.plugins.1.name", "discovery"},
    };

    std::unordered_map<std::string, std::unique_ptr<FakeCtx>> plugins;
    plugins["os_info"] = std::make_unique<FakeCtx>();
    plugins["discovery"] = std::make_unique<FakeCtx>();
    plugins["status"] = std::make_unique<FakeCtx>();

    yuzu::agent::detail::sync_master_config_to_plugins(master, plugins);

    for (const auto& name : {"os_info", "discovery", "status"}) {
        const auto& cfg = plugins[name]->config;
        REQUIRE(cfg.at("agent.id") == "abc");
        REQUIRE(cfg.at("agent.plugins.count") == "3");
        REQUIRE(cfg.at("agent.modules.count") == "5");
        REQUIRE(cfg.at("agent.plugins.0.name") == "os_info");
        REQUIRE(cfg.at("agent.plugins.1.name") == "discovery");
    }
}

TEST_CASE("sync_master_config_to_plugins overwrites stale snapshot values",
          "[agent][config_sync]") {
    // This is the actual production scenario: per-plugin contexts hold a
    // snapshot taken before the master gained agent.plugins.count, so the
    // pre-sync value is the empty string (or in the test, an old value).
    std::unordered_map<std::string, std::string> master = {
        {"agent.plugins.count", "45"},
    };

    std::unordered_map<std::string, std::unique_ptr<FakeCtx>> plugins;
    auto stale = std::make_unique<FakeCtx>();
    stale->config["agent.plugins.count"] = ""; // empty snapshot — the bug
    plugins["agent_actions"] = std::move(stale);

    yuzu::agent::detail::sync_master_config_to_plugins(master, plugins);

    REQUIRE(plugins["agent_actions"]->config.at("agent.plugins.count") == "45");
}

TEST_CASE("sync_master_config_to_plugins is a no-op on empty master", "[agent][config_sync]") {
    std::unordered_map<std::string, std::string> master;
    std::unordered_map<std::string, std::unique_ptr<FakeCtx>> plugins;
    auto p = std::make_unique<FakeCtx>();
    p->config["agent.id"] = "preserved";
    plugins["x"] = std::move(p);

    yuzu::agent::detail::sync_master_config_to_plugins(master, plugins);

    // Empty master must not erase pre-existing per-plugin keys.
    REQUIRE(plugins["x"]->config.at("agent.id") == "preserved");
}

TEST_CASE("sync_master_config_to_plugins is a no-op on empty plugin set", "[agent][config_sync]") {
    std::unordered_map<std::string, std::string> master = {{"agent.id", "abc"}};
    std::unordered_map<std::string, std::unique_ptr<FakeCtx>> plugins;
    // Must not throw or trip UB on empty target.
    yuzu::agent::detail::sync_master_config_to_plugins(master, plugins);
    REQUIRE(plugins.empty());
}

// ── Session bridge declarations (ABI v5) and listed loading ─────────────────

namespace {

/// A copy of a compiled fixture in `dir`, so a scan sees only what a case put there.
fs::path stage_fixture(std::string_view base_name, const fs::path& dir) {
    const auto fixture = require_fixture_plugin(base_name);
    const auto staged = dir / fixture.filename();
    std::error_code ec;
    fs::copy_file(fixture, staged, fs::copy_options::overwrite_existing, ec);
    REQUIRE_FALSE(ec);
    return staged;
}

} // namespace

TEST_CASE("PluginLoader rejects a plugin with an invalid session declaration",
          "[plugin_loader][session_declaration]") {
    yuzu::test::TempDir tmp{"yuzu_test_session_decl_plugin_"};
    fs::create_directories(tmp.path);
    const auto invalid = stage_fixture("session_invalid_fixture_plugin", tmp.path);
    const auto valid = stage_fixture("session_fixture_plugin", tmp.path);

    auto result = yuzu::agent::PluginLoader::scan(tmp.path);

    REQUIRE(result.loaded.size() == 1);
    CHECK(std::string_view{result.loaded.front().descriptor()->name} == "session_fixture");
    REQUIRE(result.errors.size() == 1);
    CHECK(result.errors.front().path == invalid.string());
    CHECK(result.errors.front().reason.starts_with(
        yuzu::agent::kInvalidSessionDeclarationReason));
}

TEST_CASE("PluginLoader records the path and hash a session helper needs",
          "[plugin_loader][session_declaration]") {
    yuzu::test::TempDir tmp{"yuzu_test_session_hash_plugin_"};
    fs::create_directories(tmp.path);
    const auto session = stage_fixture("session_fixture_plugin", tmp.path);
    const auto plain = stage_fixture("abi3_fixture_plugin", tmp.path);
    const auto expected = yuzu::agent::sha256_file(session);
    REQUIRE(expected.size() == 64);

    auto result = yuzu::agent::PluginLoader::scan(tmp.path);

    REQUIRE(result.errors.empty());
    REQUIRE(result.loaded.size() == 2);
    for (const auto& handle : result.loaded) {
        CHECK(handle.source_path().is_absolute());
        if (std::string_view{handle.descriptor()->name} == "session_fixture") {
            CHECK(handle.source_path() == session);
            CHECK(handle.sha256() == expected);
        } else {
            CHECK(handle.source_path() == plain);
            CHECK(handle.sha256().empty()); // declares nothing for this OS
        }
    }
}

TEST_CASE("PluginLoader::load_listed loads the listed file only, and only with its hash",
          "[plugin_loader][load_listed]") {
    yuzu::test::TempDir tmp{"yuzu_test_listed_plugin_"};
    fs::create_directories(tmp.path);
    const auto listed = stage_fixture("session_fixture_plugin", tmp.path);
    (void)stage_fixture("abi3_fixture_plugin", tmp.path); // beside it, never listed
    const auto sha = yuzu::agent::sha256_file(listed);

    SECTION("matching hash") {
        const std::vector<yuzu::agent::ListedPlugin> list{{listed, sha}};
        auto result = yuzu::agent::PluginLoader::load_listed(list);
        REQUIRE(result.errors.empty());
        REQUIRE(result.loaded.size() == 1);
        CHECK(std::string_view{result.loaded.front().descriptor()->name} == "session_fixture");
        CHECK(result.loaded.front().sha256() == sha);
        CHECK(result.loaded.front().source_path() == listed);
    }
    SECTION("mismatched or empty hash") {
        for (const auto& wrong : {std::string(64, '0'), std::string{}}) {
            const std::vector<yuzu::agent::ListedPlugin> list{{listed, wrong}};
            auto result = yuzu::agent::PluginLoader::load_listed(list);
            CHECK(result.loaded.empty());
            REQUIRE(result.errors.size() == 1);
            CHECK(result.errors.front().reason.starts_with("SHA-256 hash mismatch"));
        }
    }
    SECTION("a relative path, a wrong extension or a missing file") {
        auto renamed = listed;
        renamed.replace_extension(".bin");
        std::error_code ec;
        fs::copy_file(listed, renamed, ec);
        REQUIRE_FALSE(ec);
        const std::vector<yuzu::agent::ListedPlugin> list{
            {listed.filename(), sha},
            {renamed, sha},
            {tmp.path / (std::string{"absent"} + kPluginExt), sha}};
        auto result = yuzu::agent::PluginLoader::load_listed(list);
        CHECK(result.loaded.empty());
        REQUIRE(result.errors.size() == 3);
        CHECK(result.errors[0].reason.starts_with("a listed plugin path must be absolute"));
        CHECK(result.errors[1].reason.starts_with("a listed plugin path must be absolute"));
        CHECK(result.errors[2].reason == "listed plugin is not a regular file");
    }
    SECTION("an invalid session declaration") {
        const auto invalid = stage_fixture("session_invalid_fixture_plugin", tmp.path);
        const std::vector<yuzu::agent::ListedPlugin> list{
            {invalid, yuzu::agent::sha256_file(invalid)}};
        auto result = yuzu::agent::PluginLoader::load_listed(list);
        CHECK(result.loaded.empty());
        REQUIRE(result.errors.size() == 1);
        CHECK(result.errors.front().reason.starts_with(
            yuzu::agent::kInvalidSessionDeclarationReason));
    }
}

TEST_CASE("PluginLoader::load_listed loads the file whose hash was checked, not what the path "
          "names afterwards",
          "[plugin_loader][load_listed]") {
    yuzu::test::TempDir tmp{"yuzu_test_listed_swap_plugin_"};
    fs::create_directories(tmp.path);
    const auto listed = stage_fixture("session_fixture_plugin", tmp.path);
    const auto other = stage_fixture("abi3_fixture_plugin", tmp.path);
    const auto sha = yuzu::agent::sha256_file(listed);
    const std::vector<yuzu::agent::ListedPlugin> list{{listed, sha}};

    // Another library renamed over the listed path in the window between the hash check and the
    // load. Delete the held-descriptor load (macOS) and the swapped library is the one loaded.
    std::error_code swap_ec;
    auto result = yuzu::agent::PluginLoader::load_listed_for_test(
        list, [&] { fs::rename(other, listed, swap_ec); });

#ifdef _WIN32
    CHECK(swap_ec); // the held handle forbids the rename
#else
    CHECK_FALSE(swap_ec); // the path entry names the other library
#endif
    REQUIRE(result.errors.empty());
    REQUIRE(result.loaded.size() == 1);
    CHECK(std::string_view{result.loaded.front().descriptor()->name} == "session_fixture");
    CHECK(result.loaded.front().sha256() == sha);
}

TEST_CASE("PluginLoader::scan loads the file whose hash was checked, not what the path names "
          "afterwards",
          "[plugin_loader][scan_held]") {
    yuzu::test::TempDir tmp{"yuzu_test_scan_swap_plugin_"};
    yuzu::test::TempDir aside{"yuzu_test_scan_swap_other_"};
    fs::create_directories(tmp.path);
    fs::create_directories(aside.path);
    const auto scanned = stage_fixture("session_fixture_plugin", tmp.path);
    const auto other = stage_fixture("abi3_fixture_plugin", aside.path); // outside the scanned directory
    const auto sha = yuzu::agent::sha256_file(scanned);

    // Another library renamed over the scanned path between the hash check and the load. Load by
    // path instead of the held descriptor and the swapped library is the one loaded.
    std::error_code swap_ec;
    auto result = yuzu::agent::PluginLoader::scan_for_test(
        tmp.path, {{scanned.filename().string(), sha}}, {},
        [&] { fs::rename(other, scanned, swap_ec); });

#ifdef _WIN32
    CHECK(swap_ec); // the held handle forbids the rename
#else
    CHECK_FALSE(swap_ec); // the path entry names the other library
#endif
    REQUIRE(result.errors.empty());
    REQUIRE(result.loaded.size() == 1);
    CHECK(std::string_view{result.loaded.front().descriptor()->name} == "session_fixture");
}

TEST_CASE("PluginLoader::scan checks the signature of the file it holds open, not of what the path "
          "names afterwards",
          "[plugin_loader][signing][scan_held]") {
    auto fx = build_signing_fixtures(); // a signed file and its signature, outside the scanned directory
    yuzu::test::TempDir tmp{"yuzu_test_scan_sig_swap_"};
    fs::create_directories(tmp.path);
    const auto scanned = stage_fixture("session_fixture_plugin", tmp.path); // unsigned
    const yuzu::agent::PluginSigningPolicy policy{fx.trust_bundle, /*require_signature=*/true};

    // The signed file and its signature renamed over the scanned path before the signature check.
    // Check by path and the signed bytes pass while the unsigned held file is loaded.
    std::error_code swap_ec, sig_ec;
    auto result = yuzu::agent::PluginLoader::scan_for_test(tmp.path, {}, policy, [&] {
        fs::rename(fx.sig_file, fs::path{scanned.string() + ".sig"}, sig_ec);
        fs::rename(fx.artifact_file, scanned, swap_ec);
    });

#ifdef _WIN32
    CHECK(swap_ec); // the held handle forbids the rename
#else
    CHECK_FALSE(swap_ec);
#endif
    CHECK_FALSE(sig_ec);
    CHECK(result.loaded.empty());
    REQUIRE(result.errors.size() == 1);
    CHECK(result.errors.front().reason.starts_with(yuzu::agent::kSignatureInvalidReason));
}

#ifdef __linux__
TEST_CASE("PluginLoader::load_listed on Linux fails closed when the held file is not loadable, "
          "whatever the path names afterwards",
          "[plugin_loader][load_listed]") {
    yuzu::test::TempDir tmp{"yuzu_test_listed_held_plugin_"};
    fs::create_directories(tmp.path);
    const auto library = stage_fixture("session_fixture_plugin", tmp.path);
    // The listed entry is a text file with its own real hash: the hash check passes, and the held
    // descriptor is not a loadable image.
    const auto listed = tmp.path / "held_text_plugin.so";
    {
        std::ofstream out{listed, std::ios::binary};
        out << "this is not a shared object\n";
    }
    const auto sha = yuzu::agent::sha256_file(listed);
    const std::vector<yuzu::agent::ListedPlugin> list{{listed, sha}};

    // A loadable library is renamed over the listed path between the hash check and the load. The
    // load goes through the held descriptor and nothing else: add a path fallback to the load in
    // plugin_loader.cpp and the renamed library loads, so this case fails.
    std::error_code swap_ec;
    auto result = yuzu::agent::PluginLoader::load_listed_for_test(
        list, [&] { fs::rename(library, listed, swap_ec); });

    CHECK_FALSE(swap_ec); // the rename succeeded: the path names the loadable library
    CHECK(result.loaded.empty());
    REQUIRE(result.errors.size() == 1);
    CHECK(result.errors.front().path == listed.string());
}
#endif

#ifdef __APPLE__
namespace {

// True while the page holding `address` is mapped in this process (mach_vm_region answers the
// region at or after the address, so a start above it means the page is gone).
bool is_mapped(const void* address) {
    mach_vm_address_t start = reinterpret_cast<mach_vm_address_t>(address);
    mach_vm_size_t size = 0;
    vm_region_basic_info_data_64_t info{};
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object = MACH_PORT_NULL;
    if (mach_vm_region(mach_task_self(), &start, &size, VM_REGION_BASIC_INFO_64,
                       reinterpret_cast<vm_region_info_t>(&info), &count, &object) != KERN_SUCCESS)
        return false;
    return start <= reinterpret_cast<mach_vm_address_t>(address);
}

} // namespace

// Each file of a scan is loaded through its own descriptor's `/dev/fd/N` path: a pass that let a
// number come round again would hand the second load the first library.
TEST_CASE("PluginLoader::scan on macOS loads each file of a directory as itself",
          "[plugin_loader][scan_held]") {
    yuzu::test::TempDir tmp{"yuzu_test_scan_mac_pair_"};
    fs::create_directories(tmp.path);
    const auto session = stage_fixture("session_fixture_plugin", tmp.path);
    const auto plain = stage_fixture("abi3_fixture_plugin", tmp.path);

    auto result = yuzu::agent::PluginLoader::scan(tmp.path);

    REQUIRE(result.errors.empty());
    REQUIRE(result.loaded.size() == 2);
    for (const auto& handle : result.loaded) {
        const std::string_view name{handle.descriptor()->name};
        CHECK(name == (handle.source_path() == session ? "session_fixture" : "abi3_fixture"));
        CHECK(handle.path() == handle.source_path().string()); // never /dev/fd/N
    }
}

TEST_CASE("PluginLoader::load_listed on macOS names the real path and never unmaps",
          "[plugin_loader][load_listed]") {
    yuzu::test::TempDir tmp{"yuzu_test_listed_mac_plugin_"};
    fs::create_directories(tmp.path);
    const auto listed = stage_fixture("session_fixture_plugin", tmp.path);
    const std::vector<yuzu::agent::ListedPlugin> list{{listed, yuzu::agent::sha256_file(listed)}};

    const void* code = nullptr;
    {
        auto result = yuzu::agent::PluginLoader::load_listed(list);
        REQUIRE(result.errors.empty());
        REQUIRE(result.loaded.size() == 1);
        const auto& handle = result.loaded.front();
        CHECK(handle.source_path() == listed);
        CHECK(handle.path() == listed.string()); // never /dev/fd/N
        code = reinterpret_cast<const void*>(handle.descriptor()->shutdown);
        REQUIRE(code != nullptr);
        REQUIRE(is_mapped(code));
    } // the handle is destroyed here: dlclose
    // Drop RTLD_NODELETE from the listed load and the image is unmapped, so this fails.
    CHECK(is_mapped(code));
}
#endif
