/**
 * test_component_root.cpp -- the operator root of the components plugin (component_root.hpp): the POSIX
 * and Windows parse, and the causes the leg's answers map to. Pure: no file, no clock, no OS call; the
 * Windows drive type is injected, so every case runs on every OS.
 *
 * MUTATION NOTES (each assertion below FAILS if the named wiring is removed):
 *  - accepting `/`, a drive root, a relative path, a NUL or control byte, a "." or ".." component or a
 *    doubled separator fails the refusal cases: the root would be a spelling nothing judged.
 *  - not asking win_refusal fails the Windows refusal case: a UNC, device or mapped-drive root would
 *    reach the leg.
 *  - folding every ReadStatus or RootState into one cause fails the mapping cases; a status added to
 *    either vocabulary without a cause does not compile (the mappings have no default).
 */
#include <catch2/catch_test_macros.hpp>

#include "component_root.hpp"

#include <string>
#include <string_view>

using namespace yuzu::components;
using yuzu::shared::fs_read::ReadStatus;
using yuzu::shared::fs_walk::RootState;

namespace {

constexpr unsigned kFixed = 3;
constexpr unsigned kRemote = 4;

auto fixed_drive = [](char) -> unsigned { return kFixed; };

RootCause cause_of(const std::expected<std::string, RootCause>& r) {
    REQUIRE_FALSE(r.has_value());
    return r.error();
}

} // namespace

TEST_CASE("component root: a plain absolute POSIX path parses and loses one trailing slash",
          "[runtime][component_root][components]") {
    CHECK(parse_posix_root("/opt/acme").value() == "/opt/acme");
    CHECK(parse_posix_root("/opt/acme/").value() == "/opt/acme");
    CHECK(parse_posix_root("/a").value() == "/a");
    CHECK(parse_posix_root("/opt/a b/\xC3\xA9").value() == "/opt/a b/\xC3\xA9");
}

TEST_CASE("component root: relative, whole-filesystem, control-byte and dot roots are invalid",
          "[runtime][component_root][components]") {
    const std::string nul("/opt/a\0b", 8);
    for (const std::string_view bad : {std::string_view{}, std::string_view{"/"}, std::string_view{"//"},
                                       std::string_view{"opt/acme"}, std::string_view{"./acme"},
                                       std::string_view{"/opt/../etc"}, std::string_view{"/opt/./a"},
                                       std::string_view{"/.."}, std::string_view{"/opt//a"},
                                       std::string_view{"/opt/a//"}, std::string_view{"/opt/a\tb"},
                                       std::string_view{"/opt/a\nb"}, std::string_view{"/opt/a\x1b[0m"},
                                       std::string_view{"/opt/a\x7f"}, std::string_view{nul}})
        CHECK(cause_of(parse_posix_root(bad)) == RootCause::invalid);
}

TEST_CASE("component root: a root past PATH_MAX is invalid", "[runtime][component_root][components]") {
    const std::string longest = "/" + std::string(kMaxRootBytes - 1, 'a');
    CHECK(parse_posix_root(longest).has_value());
    CHECK(cause_of(parse_posix_root(longest + "a")) == RootCause::invalid);
}

TEST_CASE("component root: a Windows drive path parses to one canonical spelling",
          "[runtime][component_root][components]") {
    CHECK(parse_windows_root("C:\\Program Files\\Acme", fixed_drive).value() == "C:\\Program Files\\Acme");
    CHECK(parse_windows_root("C:/Program Files/Acme/", fixed_drive).value() == "C:\\Program Files\\Acme");
    CHECK(parse_windows_root("\\\\?\\D:\\data", fixed_drive).value() == "D:\\data");
}

TEST_CASE("component root: a Windows drive root, relative path or dot component is invalid",
          "[runtime][component_root][components]") {
    for (const std::string_view bad : {"C:\\", "C:/", "C:", "C:acme", "\\acme", "acme", "C:\\a\\..\\b",
                                       "C:\\a\\.\\b", "C:\\a\\\\b", "C:\\a\tb", ""})
        CHECK(cause_of(parse_windows_root(bad, fixed_drive)) == RootCause::invalid);
}

TEST_CASE("component root: a UNC, device, reserved-name or non-fixed drive Windows root is refused",
          "[runtime][component_root][components]") {
    for (const std::string_view bad : {"\\\\host\\share\\x", "\\\\.\\C:\\x", "\\\\?\\UNC\\host\\share",
                                       "\\??\\C:\\x", "C:\\a\\NUL"})
        CHECK(cause_of(parse_windows_root(bad, fixed_drive)) == RootCause::refused);
    CHECK(cause_of(parse_windows_root("Z:\\mapped", [](char) -> unsigned { return kRemote; })) ==
          RootCause::refused);
}

TEST_CASE("component root: the drive type is asked once, and only for a drive-letter spelling",
          "[runtime][component_root][components]") {
    int asked = 0;
    const auto counting = [&asked](char) -> unsigned {
        ++asked;
        return kFixed;
    };
    CHECK(parse_windows_root("C:\\a", counting).has_value());
    CHECK(asked == 1);
    asked = 0;
    CHECK_FALSE(parse_windows_root("\\\\host\\share", counting).has_value());
    CHECK(asked == 0);
}

TEST_CASE("component root: every ReadStatus and RootState maps to a cause, ok to none",
          "[runtime][component_root][components]") {
    CHECK_FALSE(root_cause_of(ReadStatus::ok).has_value());
    CHECK(root_cause_of(ReadStatus::not_found) == RootCause::not_found);
    CHECK(root_cause_of(ReadStatus::link) == RootCause::link);
    CHECK(root_cause_of(ReadStatus::not_regular) == RootCause::not_directory);
    for (const ReadStatus s : {ReadStatus::placeholder, ReadStatus::mount_refused, ReadStatus::refused})
        CHECK(root_cause_of(s) == RootCause::refused);
    CHECK(root_cause_of(ReadStatus::invalid) == RootCause::invalid);
    for (const ReadStatus s : {ReadStatus::permission_denied, ReadStatus::io, ReadStatus::busy,
                               ReadStatus::partial, ReadStatus::unanswered, ReadStatus::changed})
        CHECK(root_cause_of(s) == RootCause::unreadable);

    CHECK_FALSE(root_cause_of(RootState::ok).has_value());
    CHECK(root_cause_of(RootState::is_link) == RootCause::link);
    CHECK(root_cause_of(RootState::not_found) == RootCause::not_found);
    CHECK(root_cause_of(RootState::not_a_directory) == RootCause::not_directory);
    CHECK(root_cause_of(RootState::other) == RootCause::unreadable);
}

TEST_CASE("component root: the six cause tokens are fixed", "[runtime][component_root][components]") {
    CHECK(to_token(RootCause::invalid) == "root_invalid");
    CHECK(to_token(RootCause::not_found) == "root_not_found");
    CHECK(to_token(RootCause::link) == "root_link");
    CHECK(to_token(RootCause::refused) == "root_refused");
    CHECK(to_token(RootCause::not_directory) == "root_not_directory");
    CHECK(to_token(RootCause::unreadable) == "root_unreadable");
}
