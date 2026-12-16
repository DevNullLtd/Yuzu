/**
 * test_files_get_acl_dispatcher.cpp -- loads the ACTUAL built filesystem plugin via
 * PluginHandle::load and drives `get_acl` through yuzu::agent::LocalDispatcher, so the real
 * per-OS acquisition leg (Linux getxattr, macOS acl_get_file, Windows GetNamedSecurityInfo)
 * runs on the build host. test_files_acl_parsers.cpp covers the decoders; this TU covers
 * the shell around them: the row order, the failure rows and, on Linux, the default-ACL-only
 * aggregation.
 *
 * UNGUARDED TU on every OS; only per-OS assertions inside a test body are #if'd.
 */
#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/plugin_loader.hpp>
#include <yuzu/plugin.h>
#include <yuzu/plugin.hpp>

#include "filesystem_acl_parsers.hpp"
#include "files_dispatcher_test_support.hpp"
#include "local_dispatcher.hpp"
#include "test_helpers.hpp"

#include <atomic>
#include <cctype>
#include <thread>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#if defined(__linux__)
#include <set>
#include <sys/xattr.h>
#endif
#if defined(__APPLE__)
#include <sys/acl.h>
#include <uuid/uuid.h>
#endif

namespace fs = std::filesystem;

using yuzu::test::filesystem_dispatcher_support::captured_rows;
using yuzu::test::filesystem_dispatcher_support::load_or_fail;
using yuzu::test::filesystem_dispatcher_support::LoadedPlugin;

namespace {

bool starts_with(const std::string& s, const std::string& p) {
    return s.rfind(p, 0) == 0;
}

yuzu::agent::LocalDispatcher::Result get_acl(const LoadedPlugin& p, const std::string& path) {
    const YuzuParam params[] = {{"path", path.c_str()}};
    yuzu::agent::LocalDispatcher dispatcher;
    return dispatcher.run(p.descriptor, "get_acl", params);
}

fs::path make_file(const yuzu::test::TempDir& d) {
    fs::create_directories(d.path);
    auto f = d.path / "f";
    std::ofstream{f} << "x";
    return f;
}

} // namespace

TEST_CASE("filesystem get_acl: a missing path parameter is refused",
          "[filesystem][acl][dispatcher]") {
    auto plugin = load_or_fail();
    if (!plugin)
        return;
    yuzu::agent::LocalDispatcher dispatcher;
    const auto result = dispatcher.run(plugin->descriptor, "get_acl");
    CHECK(result.rc == 1);
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0] == "error|missing required parameter: path");
}

TEST_CASE("filesystem get_acl: a path that does not exist is an error, not an empty ACL",
          "[filesystem][acl][dispatcher]") {
    auto plugin = load_or_fail();
    if (!plugin)
        return;
    yuzu::test::TempDir dir{"yuzu_test_acl_"};
    const auto result = get_acl(*plugin, (dir.path / "absent").string());
    CHECK(result.rc == 1);
    const auto rows = captured_rows(result.captured);
    REQUIRE_FALSE(rows.empty());
    CHECK(starts_with(rows.back(), "error|"));
    for (const auto& r : rows)
        CHECK_FALSE(starts_with(r, "acl|"));
}

TEST_CASE("filesystem get_acl: a plain file reports owner, mode and an acl row, rc 0",
          "[filesystem][acl][dispatcher]") {
    auto plugin = load_or_fail();
    if (!plugin)
        return;
    yuzu::test::TempDir dir{"yuzu_test_acl_"};
    const auto result = get_acl(*plugin, make_file(dir).string());
    CHECK(result.rc == 0);
    const auto rows = captured_rows(result.captured);
    REQUIRE_FALSE(rows.empty());
    for (const auto& r : rows)
        CHECK_FALSE(starts_with(r, "error|"));
#if defined(_WIN32)
    CHECK(starts_with(rows[0], "sddl|"));
    bool control = false;
    for (const auto& r : rows)
        control = control || starts_with(r, "control|");
    CHECK(control);
    // A file in %TEMP% always carries ACEs. Each row is `ace|<type>|<principal>|<mask>|<flags>`:
    // exactly four unescaped '|' (escaped pipes in a principal are `\\|`).
    std::size_t ace_rows = 0;
    for (const auto& r : rows) {
        if (!starts_with(r, "ace|"))
            continue;
        ++ace_rows;
        std::size_t seps = 0;
        for (std::size_t i = 0; i < r.size(); ++i)
            if (r[i] == '|' && (i == 0 || r[i - 1] != '\\'))
                ++seps;
        CHECK(seps == 4);
    }
    CHECK(ace_rows >= 1);
#else
    REQUIRE(rows.size() >= 5);
    CHECK(starts_with(rows[0], "owner|"));
    CHECK(starts_with(rows[1], "group|"));
    CHECK(starts_with(rows[2], "permissions|"));
    CHECK(starts_with(rows[3], "mode|"));
    CHECK(starts_with(rows[4], "acl|")); // none, extended or unsupported -- never absent
#endif
}

#ifndef YUZU_TEST_FIXTURE_DIR
#define YUZU_TEST_FIXTURE_DIR "tests/unit/fixtures"
#endif

#if defined(__linux__)
namespace {

/// Splits a row on unescaped '|' (a backslash-escaped pipe is data).
std::vector<std::string> fields(const std::string& row) {
    std::vector<std::string> out;
    std::string cur;
    for (std::size_t i = 0; i < row.size(); ++i) {
        if (row[i] == '\\' && i + 1 < row.size() && row[i + 1] == '|') {
            cur += '|';
            ++i;
        } else if (row[i] == '|') {
            out.push_back(cur);
            cur.clear();
        } else {
            cur += row[i];
        }
    }
    out.push_back(cur);
    return out;
}

/// The real captured xattr bytes (fixtures/wave11/filesystem_acl/linux/<name>.hex: `0x` + hex).
std::string fixture_xattr_bytes(const std::string& name) {
    const auto path =
        fs::path{YUZU_TEST_FIXTURE_DIR} / "wave11" / "filesystem_acl" / "linux" / name;
    INFO("fixture path: " << path.string());
    REQUIRE(fs::exists(path));
    std::ifstream f(path, std::ios::binary);
    std::ostringstream ss;
    ss << f.rdbuf();
    const std::string text = ss.str();
    auto p = text.find("0x");
    REQUIRE(p != std::string::npos);
    std::string out;
    for (p += 2; p + 1 < text.size() && std::isxdigit(static_cast<unsigned char>(text[p])); p += 2)
        out.push_back(static_cast<char>(std::stoi(text.substr(p, 2), nullptr, 16)));
    return out;
}

/// Sets `xattr` to the captured bytes. Returns false (the caller SKIPs, visibly) when the temp
/// filesystem does not do POSIX ACLs (ENOTSUP/EOPNOTSUPP) or the runner cannot map the fixture's
/// uids/gids (EINVAL); any other failure (EPERM, ...) is a real problem and fails the case, so
/// the test cannot go green having asserted nothing.
bool set_acl_xattr(const fs::path& target, const char* xattr, const std::string& blob) {
    if (::setxattr(target.c_str(), xattr, blob.data(), blob.size(), 0) == 0)
        return true;
    const int e = errno;
    if (e == ENOTSUP || e == EOPNOTSUPP || e == EINVAL)
        return false;
    FAIL("setxattr " << xattr << " failed unexpectedly: errno " << e);
    return false;
}

std::size_t expected_entries(const std::string& blob) {
    auto decoded = yuzu::filesystem::acl::decode_posix_acl_xattr(blob);
    REQUIRE(decoded.has_value());
    return decoded->size();
}

} // namespace

TEST_CASE("filesystem get_acl: a directory with only a default ACL reports every entry as default",
          "[filesystem][acl][dispatcher][linux]") {
    auto plugin = load_or_fail();
    if (!plugin)
        return;
    yuzu::test::TempDir dir{"yuzu_test_acl_"};
    fs::create_directories(dir.path);
    const auto blob = fixture_xattr_bytes("posix_acl_default.hex");
    if (!set_acl_xattr(dir.path, "system.posix_acl_default", blob))
        SKIP("the temp filesystem does not support POSIX ACL xattrs");
    const auto result = get_acl(*plugin, dir.path.string());
    CHECK(result.rc == 0);
    bool extended = false;
    std::size_t ace_rows = 0;
    for (const auto& r : captured_rows(result.captured)) {
        extended = extended || r == "acl|extended|-";
        if (starts_with(r, "ace|")) {
            ++ace_rows;
            REQUIRE(r.size() > 8);
            CHECK(r.substr(r.size() - 8) == "|default");
        }
    }
    CHECK(extended);
    CHECK(ace_rows == expected_entries(blob));
}

TEST_CASE("filesystem get_acl: a file with an access ACL reports its entries, none as default",
          "[filesystem][acl][dispatcher][linux]") {
    auto plugin = load_or_fail();
    if (!plugin)
        return;
    yuzu::test::TempDir dir{"yuzu_test_acl_"};
    const auto file = make_file(dir);
    const auto blob = fixture_xattr_bytes("posix_acl_access.hex");
    if (!set_acl_xattr(file, "system.posix_acl_access", blob))
        SKIP("the temp filesystem does not support POSIX ACL xattrs");
    const auto result = get_acl(*plugin, file.string());
    CHECK(result.rc == 0);
    bool extended = false;
    std::size_t ace_rows = 0;
    for (const auto& r : captured_rows(result.captured)) {
        extended = extended || r == "acl|extended|-";
        if (starts_with(r, "ace|")) {
            ++ace_rows;
            CHECK_FALSE((r.size() >= 8 && r.substr(r.size() - 8) == "|default"));
        }
    }
    CHECK(extended);
    CHECK(ace_rows == expected_entries(blob));
    // The fixture's permission columns (getfacl: rw-, rw-, r--, r-x, rwx, r--), as a multiset:
    // a plugin that swapped rwx bits or dropped the perms would still pass the row count.
    std::multiset<std::string> perms;
    for (const auto& r : captured_rows(result.captured)) {
        if (!starts_with(r, "ace|"))
            continue;
        const auto f = fields(r);
        REQUIRE(f.size() == 5);
        perms.insert(f[3]);
    }
    CHECK(perms == std::multiset<std::string>{"rw-", "rw-", "r--", "r-x", "rwx", "r--"});
}
#endif

#if defined(__APPLE__)
TEST_CASE("filesystem get_acl: a file with an extended ACL reports its allow entry",
          "[filesystem][acl][dispatcher][macos]") {
    auto plugin = load_or_fail();
    if (!plugin)
        return;
    yuzu::test::TempDir dir{"yuzu_test_acl_"};
    const auto file = make_file(dir);

    uuid_t who;
    uuid_generate_random(who); // unresolved on purpose: the row names the UUID
    std::unique_ptr<std::remove_pointer_t<acl_t>, int (*)(void*)> acl{acl_init(1), acl_free};
    REQUIRE(acl);
    acl_entry_t entry = nullptr;
    acl_t raw = acl.release(); // acl_create_entry may reallocate, so hand it the raw handle
    const int create_rc = acl_create_entry(&raw, &entry);
    acl.reset(raw);
    REQUIRE(create_rc == 0);
    REQUIRE(acl_set_tag_type(entry, ACL_EXTENDED_ALLOW) == 0);
    REQUIRE(acl_set_qualifier(entry, who) == 0);
    acl_permset_t perms = nullptr;
    REQUIRE(acl_get_permset(entry, &perms) == 0);
    REQUIRE(acl_add_perm(perms, ACL_READ_DATA) == 0);
    REQUIRE(acl_set_file(file.c_str(), ACL_TYPE_EXTENDED, acl.get()) == 0);

    const auto result = get_acl(*plugin, file.string());
    CHECK(result.rc == 0);
    const auto rows = captured_rows(result.captured);
    bool extended = false;
    std::size_t allow_rows = 0;
    for (const auto& r : rows) {
        extended = extended || r == "acl|extended|-";
        if (starts_with(r, "ace|allow|user:") && r.size() > 7 &&
            r.substr(r.size() - 7) == "|read|-")
            ++allow_rows;
    }
    CHECK(extended);
    CHECK(allow_rows == 1);
}
#endif

#ifndef _WIN32
// F63: owner/group resolve through the reentrant lookups, so concurrent get_acl calls on
// different pool threads never see each other's (or a torn) name. Two paths with different owners
// are interleaved; every call must report ITS path's owner. Under TSan the old
// getpwuid()/getgrgid() statics are reported as a race.
TEST_CASE("filesystem get_acl: concurrent owner/group lookups stay coherent",
          "[filesystem][acl][dispatcher][tsan]") {
    auto plugin = load_or_fail();
    if (!plugin)
        return;
    yuzu::test::TempDir dir{"yuzu_test_acl_conc_"};
    const auto mine = make_file(dir).string();
    const std::string root_path = "/etc/passwd"; // owned by uid 0 on every supported Linux/macOS
    std::error_code ec;
    if (!fs::exists(root_path, ec))
        return;

    const auto owner_of = [&](const std::string& path) {
        for (const auto& r : captured_rows(get_acl(*plugin, path).captured))
            if (starts_with(r, "owner|"))
                return r;
        return std::string{};
    };
    const std::string expect_mine = owner_of(mine);
    const std::string expect_root = owner_of(root_path);
    REQUIRE_FALSE(expect_mine.empty());
    REQUIRE_FALSE(expect_root.empty());

    std::atomic<int> wrong{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t)
        threads.emplace_back([&, t] {
            for (int i = 0; i < 200; ++i) {
                const bool use_root = ((t + i) % 2) == 0;
                if (owner_of(use_root ? root_path : mine) != (use_root ? expect_root : expect_mine))
                    ++wrong;
            }
        });
    for (auto& th : threads)
        th.join();
    CHECK(wrong.load() == 0);
}
#endif
