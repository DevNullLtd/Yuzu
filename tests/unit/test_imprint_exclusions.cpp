/**
 * test_imprint_exclusions.cpp -- the baseline's exclusion rules (ADR-3019 D3): the operator's list,
 * its wire spelling, the match on component boundaries and Imprint's own store files. Pure: every
 * case feeds strings, none touches a filesystem.
 */
#include <catch2/catch_test_macros.hpp>

#include "imprint_exclusions.hpp"

#include <string>
#include <vector>

using namespace yuzu::imprint;
using Os = yuzu::shared::file_search::Os;

namespace {

/// A toy fold that lower-cases ASCII, so a case proves the fold is applied to both sides.
std::string toy_fold(std::string_view s) {
    std::string out{s};
    for (auto& c : out)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    return out;
}

std::string no_fold(std::string_view s) { return std::string{s}; }

std::vector<std::string> parsed(std::string_view json, Os os = Os::linux_os) {
    auto r = parse_excluded_dirs(json, os);
    REQUIRE(r.has_value());
    return *r;
}

} // namespace

TEST_CASE("imprint exclusions: a list that is not absolute, plain and bounded is refused whole",
          "[imprint][exclusions]") {
    for (const char* bad : {
             R"(["a/b"])",              // relative
             R"(["/a/../b"])",          // a .. component
             R"(["/a/./b"])",           // a . component
             R"(["/ok", "rel"])",       // one bad entry refuses the list
             R"(["/a\u0000b"])",       // a NUL
             R"([1])",                  // a non-string member
             R"({"a": "/b"})",          // not an array
             R"("/a")",                 // not an array
             "[",                       // not JSON
             R"([""])",                 // empty
         }) {
        INFO(bad);
        CHECK_FALSE(parse_excluded_dirs(bad, Os::linux_os).has_value());
    }
    // 257 entries and an over-long entry.
    nlohmann::json many = nlohmann::json::array();
    for (int i = 0; i < 257; ++i)
        many.push_back("/d" + std::to_string(i));
    CHECK_FALSE(parse_excluded_dirs(many.dump(), Os::linux_os).has_value());
    many.erase(many.size() - 1);
    CHECK(parse_excluded_dirs(many.dump(), Os::linux_os).has_value()); // 256 is the limit
    const nlohmann::json too_long = nlohmann::json::array({"/" + std::string(4096, 'x')});
    CHECK_FALSE(parse_excluded_dirs(too_long.dump(), Os::linux_os).has_value());
    CHECK(parse_excluded_dirs("[]", Os::linux_os).has_value());
    CHECK(parse_excluded_dirs("[]", Os::linux_os)->empty());
}

TEST_CASE("imprint exclusions: a list is normalised, sorted and folded to unique entries",
          "[imprint][exclusions]") {
    CHECK(parsed(R"(["/b//c/", "/a", "/a/"])") == std::vector<std::string>{"/a", "/b/c"});
    CHECK(parsed(R"(["/"])") == std::vector<std::string>{"/"});
    // Windows: either separator, the drive letter in upper case, the walk spelling X:/a.
    CHECK(parsed(R"(["c:\\Users\\x", "C:/Users/x", "d:/"])", Os::windows) ==
          std::vector<std::string>{"C:/Users/x", "D:/"});
    for (const char* bad : {R"(["/a"])", R"(["C:"])", R"(["C:a\\b"])", R"(["\\\\srv\\share"])"})
        CHECK_FALSE(parse_excluded_dirs(bad, Os::windows).has_value());
    // macOS: /var, /tmp and /etc are reached through /private, so both spellings are stored.
    CHECK(parsed(R"(["/var/db", "/opt/x", "/tmp"])", Os::macos) ==
          std::vector<std::string>{"/opt/x", "/private/tmp", "/private/var/db", "/tmp", "/var/db"});
    CHECK(parsed(R"(["/variant"])", Os::macos) == std::vector<std::string>{"/variant"});
}

TEST_CASE("imprint exclusions: the wire spelling holds no pipe and reads back to the same list",
          "[imprint][exclusions]") {
    const auto dirs = parsed(R"(["/a|b", "/c"])");
    REQUIRE(dirs == std::vector<std::string>{"/a|b", "/c"});
    CHECK(canonical_text(dirs).find('|') != std::string::npos);
    const auto wire = wire_text(dirs);
    CHECK(wire.find('|') == std::string::npos);
    CHECK(wire.find("\\u007c") != std::string::npos);
    CHECK(parsed(wire) == dirs);
    // The canonical text is ASCII whatever the names hold, and stable across a parse.
    const auto unicode = parsed(R"(["/caf\u00e9"])");
    CHECK(canonical_text(unicode).find("\\u00e9") != std::string::npos);
    CHECK(parsed(canonical_text(unicode)) == unicode);
    CHECK(canonical_text({}) == "[]");
}

TEST_CASE("imprint exclusions: a directory matches itself and what is below it, not a longer name",
          "[imprint][exclusions]") {
    const ExclusionPolicy policy{{"/a/b"}, "", no_fold};
    CHECK(policy.reason_for("/a/b") == kReasonOperator);
    CHECK(policy.reason_for("/a/b/c") == kReasonOperator);
    CHECK(policy.reason_for("/a/b/c/d/e") == kReasonOperator);
    CHECK_FALSE(policy.reason_for("/a/bc").has_value());
    CHECK_FALSE(policy.reason_for("/a").has_value());
    CHECK_FALSE(policy.reason_for("/x/a/b").has_value());
    // The root of the volume covers every path on it.
    const ExclusionPolicy all{{"/"}, "", no_fold};
    CHECK(all.reason_for("/") == kReasonOperator);
    CHECK(all.reason_for("/any/thing") == kReasonOperator);
    // Windows: the drive root is one entry and the others do not match across drives.
    const ExclusionPolicy drive{{"C:/", "D:/x"}, "", fold_for(Os::windows)};
    CHECK(drive.reason_for("C:/") == kReasonOperator);
    CHECK(drive.reason_for("c:/Windows/System32") == kReasonOperator);
    CHECK(drive.reason_for("D:/X/y") == kReasonOperator);
    CHECK_FALSE(drive.reason_for("D:/y").has_value());
    CHECK_FALSE(drive.reason_for("E:/x").has_value());
    const ExclusionPolicy none{{}, "", no_fold};
    CHECK_FALSE(none.reason_for("/a/b").has_value());
}

TEST_CASE("imprint exclusions: the fold is applied to the stored directory and the candidate",
          "[imprint][exclusions]") {
    const ExclusionPolicy folded{{"/Users/Alex/Cache"}, "", toy_fold};
    CHECK(folded.reason_for("/users/alex/cache/x") == kReasonOperator);
    CHECK(folded.reason_for("/USERS/ALEX/CACHE") == kReasonOperator);
    CHECK_FALSE(folded.reason_for("/users/alex/cachex").has_value());
    // With no fold the spelling must match byte for byte.
    const ExclusionPolicy exact{{"/Users/Alex/Cache"}, "", no_fold};
    CHECK_FALSE(exact.reason_for("/users/alex/cache/x").has_value());
    CHECK(exact.reason_for("/Users/Alex/Cache/x") == kReasonOperator);
}

TEST_CASE("imprint exclusions: Imprint's own store files in its directory are excluded, nothing else there",
          "[imprint][exclusions]") {
    const ExclusionPolicy policy{{}, "/var/agent", no_fold};
    for (const char* name : {"imprint.db", "imprint.db-wal", "imprint.db-shm", "imprint.db-journal",
                             "imprint.db.corrupt-1797266223", "imprint.db.corrupt-1797266223-wal"}) {
        INFO(name);
        CHECK(policy.reason_for(std::string{"/var/agent/"} + name) == kReasonOwnStore);
    }
    CHECK_FALSE(policy.reason_for("/var/agent/other.db").has_value());
    CHECK_FALSE(policy.reason_for("/var/agent/imprint.dbx").has_value());
    CHECK_FALSE(policy.reason_for("/var/agent/sub/imprint.db").has_value());
    CHECK_FALSE(policy.reason_for("/var/other/imprint.db").has_value());
    CHECK_FALSE(policy.reason_for("/var/agent").has_value());
    // The fold applies to the store's names too.
    const ExclusionPolicy folded{{}, "C:/ProgramData/Yuzu", fold_for(Os::windows)};
    CHECK(folded.reason_for("c:/programdata/yuzu/IMPRINT.DB-WAL") == kReasonOwnStore);
    // An operator entry and the store's rule are separate reasons.
    const ExclusionPolicy both{{"/var"}, "/var/agent", no_fold};
    CHECK(both.reason_for("/var/agent/imprint.db") == kReasonOwnStore);
    CHECK(both.reason_for("/var/agent/other") == kReasonOperator);
}
