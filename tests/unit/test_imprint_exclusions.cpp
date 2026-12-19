/**
 * test_imprint_exclusions.cpp -- the baseline's exclusion rules (ADR-3019 D3): the operator's list,
 * its wire spelling, the match on component boundaries and Imprint's own store directory. Pure: every
 * case feeds strings, none touches a filesystem.
 */
#include <catch2/catch_test_macros.hpp>

#include "fs_walk_fixture_tree.hpp"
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
    const ExclusionPolicy policy{{"/a/b"}, {}, no_fold};
    CHECK(policy.reason_for("/a/b") == kReasonOperator);
    CHECK(policy.reason_for("/a/b/c") == kReasonOperator);
    CHECK(policy.reason_for("/a/b/c/d/e") == kReasonOperator);
    CHECK_FALSE(policy.reason_for("/a/bc").has_value());
    CHECK_FALSE(policy.reason_for("/a").has_value());
    CHECK_FALSE(policy.reason_for("/x/a/b").has_value());
    // The root of the volume covers every path on it.
    const ExclusionPolicy all{{"/"}, {}, no_fold};
    CHECK(all.reason_for("/") == kReasonOperator);
    CHECK(all.reason_for("/any/thing") == kReasonOperator);
    // Windows: the drive root is one entry and the others do not match across drives.
    const ExclusionPolicy drive{{"C:/", "D:/x"}, {}, fold_for(Os::windows)};
    CHECK(drive.reason_for("C:/") == kReasonOperator);
    CHECK(drive.reason_for("c:/Windows/System32") == kReasonOperator);
    CHECK(drive.reason_for("D:/X/y") == kReasonOperator);
    CHECK_FALSE(drive.reason_for("D:/y").has_value());
    CHECK_FALSE(drive.reason_for("E:/x").has_value());
    const ExclusionPolicy none{{}, {}, no_fold};
    CHECK_FALSE(none.reason_for("/a/b").has_value());
}

TEST_CASE("imprint exclusions: the fold is applied to the stored directory and the candidate",
          "[imprint][exclusions]") {
    const ExclusionPolicy folded{{"/Users/Alex/Cache"}, {}, toy_fold};
    CHECK(folded.reason_for("/users/alex/cache/x") == kReasonOperator);
    CHECK(folded.reason_for("/USERS/ALEX/CACHE") == kReasonOperator);
    CHECK_FALSE(folded.reason_for("/users/alex/cachex").has_value());
    // With no fold the spelling must match byte for byte.
    const ExclusionPolicy exact{{"/Users/Alex/Cache"}, {}, no_fold};
    CHECK_FALSE(exact.reason_for("/users/alex/cache/x").has_value());
    CHECK(exact.reason_for("/Users/Alex/Cache/x") == kReasonOperator);
}

#ifdef _WIN32
TEST_CASE("imprint exclusions: the Windows fold treats a letter outside ASCII in either case as one name",
          "[imprint][exclusions]") {
    const auto fold = fold_for(Os::windows);
    const std::string lower = "C:/caf\xC3\xA9"; // ends in U+00E9
    const std::string upper = "C:/CAF\xC3\x89"; // ends in U+00C9
    CHECK(fold(lower) == fold(upper));
    const ExclusionPolicy policy{{lower}, {}, fold};
    CHECK(policy.reason_for(upper + "/x") == kReasonOperator);
    CHECK_FALSE(policy.reason_for("C:/cafe/x").has_value());
}
#endif

TEST_CASE("imprint exclusions: Imprint's own store directory is excluded with everything in it",
          "[imprint][exclusions]") {
    const ExclusionPolicy policy{{}, {"/var/agent"}, no_fold};
    for (const char* path : {"/var/agent", "/var/agent/imprint.db", "/var/agent/imprint.db-wal",
                             "/var/agent/imprint.db.corrupt-1797266223", "/var/agent/other.db",
                             "/var/agent/agent.key", "/var/agent/sub/deep/file"}) {
        INFO(path);
        CHECK(policy.reason_for(path) == kReasonOwnStore);
    }
    CHECK_FALSE(policy.reason_for("/var/agentx/other.db").has_value());
    CHECK_FALSE(policy.reason_for("/var/other/imprint.db").has_value());
    CHECK_FALSE(policy.reason_for("/var").has_value());
    // Every spelling the store is reached by is excluded, and the fold applies to each.
    const ExclusionPolicy spellings{{}, {"/real/data", "/link/data"}, no_fold};
    CHECK(spellings.reason_for("/real/data/kv_store.db") == kReasonOwnStore);
    CHECK(spellings.reason_for("/link/data/kv_store.db") == kReasonOwnStore);
    const ExclusionPolicy folded{{}, {"C:/ProgramData/Yuzu"}, fold_for(Os::windows)};
    CHECK(folded.reason_for("c:/programdata/yuzu/IMPRINT.DB-WAL") == kReasonOwnStore);
    CHECK(folded.reason_for("c:/programdata/YUZU/key.bin") == kReasonOwnStore);
    // An operator entry and the store's rule are separate reasons, and the store's wins where both hold.
    const ExclusionPolicy both{{"/var"}, {"/var/agent"}, no_fold};
    CHECK(both.reason_for("/var/agent/imprint.db") == kReasonOwnStore);
    CHECK(both.reason_for("/var/other") == kReasonOperator);
}

// ---- the decorator in front of a walk leg ----

namespace {

namespace fsw = yuzu::shared::fs_walk;
using Type = fsw::DirEntry::Type;

struct Noted {
    std::vector<std::pair<std::string, std::string>> rows;
    NoteFn fn() {
        return [this](std::string_view scope, std::string_view reason) {
            rows.emplace_back(std::string{scope}, std::string{reason});
        };
    }
};

Type type_in(const fsw::ListResult& r, const std::string& name) {
    for (const auto& e : r.entries)
        if (e.name == name)
            return e.type;
    FAIL("no entry " << name);
    return Type::other;
}

} // namespace

TEST_CASE("imprint exclusions: a walk never lists or visits an excluded directory and notes it once",
          "[imprint][exclusions]") {
    fsw::fixture::MemTree tree;
    tree.add_file("/r/keep/a.txt", "a");
    tree.add_file("/r/skip/b.txt", "b");
    tree.add_file("/r/skip/deep/c.txt", "c");
    tree.add_dir("/r/skipper"); // shares a prefix with an excluded name: a different directory
    const ExclusionPolicy policy{{"/r/skip"}, {}, no_fold};
    Noted noted;
    const fsw::FsOps ops = excluding(tree.ops(), policy, noted.fn());

    std::vector<std::string> visited;
    const auto result = fsw::walk_ordered(
        "/r", {}, fsw::WalkLimits{}, ops, tree.clock + std::chrono::hours{1},
        [&visited](const std::string& dir, const fsw::DirEntry& e, std::uint64_t) {
            visited.push_back(fsw::walk_detail::join(dir, e.name));
            return true;
        });
    CHECK(result.stop == fsw::Stop::complete);
    CHECK(std::ranges::find(tree.listed, "/r/skip") == tree.listed.end());
    CHECK(std::ranges::find(tree.listed, "/r/skip/deep") == tree.listed.end());
    CHECK(std::ranges::find(tree.listed, "/r/keep") != tree.listed.end());
    CHECK(std::ranges::find(tree.listed, "/r/skipper") != tree.listed.end());
    for (const auto& path : visited)
        CHECK_FALSE(path.starts_with("/r/skip/"));
    CHECK(std::ranges::find(visited, "/r/keep/a.txt") != visited.end());
    REQUIRE(noted.rows.size() == 1);
    CHECK(noted.rows[0].first == "/r/skip");
    CHECK(noted.rows[0].second == kReasonOperator);
}

TEST_CASE("imprint exclusions: a walk never lists the store's directory, and a listing inside it hides every entry",
          "[imprint][exclusions]") {
    fsw::fixture::MemTree tree;
    tree.add_file("/var/agent/imprint.db", "x");
    tree.add_file("/var/agent/kv_store.db", "x");
    tree.add_file("/var/agent/sub/token", "x");
    tree.add_file("/var/other/imprint.db", "x");
    tree.add_file("/var/agentx/file", "x");
    const ExclusionPolicy policy{{}, {"/var/agent"}, no_fold};
    Noted noted;
    const fsw::FsOps ops = excluding(tree.ops(), policy, noted.fn());

    // Listed from above, the directory is one excluded entry; its neighbours are untouched.
    const auto var = ops.list("/var", 100);
    CHECK(type_in(var, "agent") == Type::other);
    CHECK(type_in(var, "other") == Type::dir);
    CHECK(type_in(var, "agentx") == Type::dir);
    REQUIRE(noted.rows.size() == 1);
    CHECK(noted.rows[0].first == "/var/agent");
    CHECK(noted.rows[0].second == kReasonOwnStore);
    // A listing taken inside it (a nested mount point under the directory) hides files as well.
    const auto inside = ops.list("/var/agent", 100);
    CHECK(type_in(inside, "imprint.db") == Type::other);
    CHECK(type_in(inside, "kv_store.db") == Type::other);
    CHECK(type_in(inside, "sub") == Type::other);
    CHECK(type_in(ops.list("/var/other", 100), "imprint.db") == Type::file);
    // An open of any file under it is refused, and never reaches the inner leg.
    CHECK_FALSE(ops.open_file("/var/agent/imprint.db").has_value());
    CHECK_FALSE(ops.open_file("/var/agent/sub/token").has_value());
    CHECK(tree.total_opens == 0);
    CHECK(ops.open_file("/var/other/imprint.db").has_value());
    CHECK(tree.total_opens == 1);
}

TEST_CASE("imprint exclusions: a paged listing is decorated the same way and its stop hook passes through",
          "[imprint][exclusions]") {
    fsw::fixture::MemTree tree;
    tree.add_dir("/r/skip");
    tree.add_dir("/r/keep");
    fsw::FsOps base = tree.ops();
    const std::function<bool()>* seen = nullptr;
    const auto inner_page = base.list_page;
    base.list_page = [&](const std::string& d, const fsw::ListFloor& f, std::size_t cap,
                         const std::function<bool()>& stop) {
        seen = &stop;
        return inner_page(d, f, cap, stop);
    };
    const ExclusionPolicy policy{{"/r/skip"}, {}, no_fold};
    Noted noted;
    const fsw::FsOps ops = excluding(std::move(base), policy, noted.fn());

    const std::function<bool()> stop = [] { return false; };
    const auto page = ops.list_page("/r", {}, 10, stop);
    CHECK(type_in(page, "skip") == Type::other);
    CHECK(type_in(page, "keep") == Type::dir);
    CHECK(seen == &stop);
    CHECK(noted.rows.size() == 1);
}

TEST_CASE("imprint exclusions: an interrupted page is returned as it came, and a leg without paging stays so",
          "[imprint][exclusions]") {
    fsw::FsOps base;
    base.list = [](const std::string&, std::size_t) { return fsw::ListResult{}; };
    base.list_page = [](const std::string&, const fsw::ListFloor&, std::size_t, const std::function<bool()>&) {
        return fsw::interrupted_page();
    };
    const ExclusionPolicy policy{{"/r/skip"}, {}, no_fold};
    Noted noted;
    const fsw::FsOps ops = excluding(base, policy, noted.fn());
    const auto page = ops.list_page("/r", {}, 10, [] { return true; });
    CHECK(page.error);
    CHECK(page.cause == fsw::ListError::interrupted);
    CHECK(page.entries.empty());
    CHECK(noted.rows.empty());

    fsw::FsOps no_paging;
    no_paging.list = base.list;
    CHECK_FALSE(excluding(no_paging, policy, noted.fn()).list_page);
}

// ---- where an excluded directory falls on a volume ----

TEST_CASE("imprint exclusions: an excluded directory that is, or holds, a volume's root excludes the volume",
          "[imprint][exclusions]") {
    using Kind = ExclusionScope::Kind;
    for (const char* dir : {"/", "/mnt", "/mnt/data"}) {
        INFO(dir);
        CHECK(scope_on(dir, "/mnt/data", {}, no_fold).kind == Kind::whole_volume);
    }
    // a unit walked from a subdirectory of its mount is excluded by the mount point too
    CHECK(scope_on("/mnt/data", "/mnt/data/home/alex", {}, no_fold).kind == Kind::whole_volume);
    // Windows: the drive root excludes its own volume and no other
    CHECK(scope_on("C:/", "C:/", {}, no_fold).kind == Kind::whole_volume);
    CHECK(scope_on("C:/", "D:/", {}, no_fold).kind == Kind::none);
    CHECK(scope_on("D:/x", "C:/", {}, no_fold).kind == Kind::none);
}

TEST_CASE("imprint exclusions: a directory below the walk root is a subtree, named by its components",
          "[imprint][exclusions]") {
    using Kind = ExclusionScope::Kind;
    const auto below = scope_on("/mnt/data/x/y", "/mnt/data", {}, no_fold);
    CHECK(below.kind == Kind::below);
    CHECK(below.components == std::vector<std::string>{"x", "y"});
    // from the root of a Linux system
    const auto top = scope_on("/var/cache", "/", {}, no_fold);
    CHECK(top.kind == Kind::below);
    CHECK(top.components == std::vector<std::string>{"var", "cache"});
    // from a drive root
    const auto drive = scope_on("C:/Users/x", "C:/", {}, no_fold);
    CHECK(drive.kind == Kind::below);
    CHECK(drive.components == std::vector<std::string>{"Users", "x"});
}

TEST_CASE("imprint exclusions: a component boundary decides, and a nested unit owns what is under its mount",
          "[imprint][exclusions]") {
    using Kind = ExclusionScope::Kind;
    CHECK(scope_on("/mnt/database", "/mnt/data", {}, no_fold).kind == Kind::none);
    CHECK(scope_on("/mnt/dat", "/mnt/data", {}, no_fold).kind == Kind::none);
    CHECK(scope_on("/srv/x", "/mnt/data", {}, no_fold).kind == Kind::none);
    const std::vector<std::string> prune{"/mnt/data/nested"};
    // under the nested mount: that unit's, not this one's
    CHECK(scope_on("/mnt/data/nested/x", "/mnt/data", prune, no_fold).kind == Kind::none);
    CHECK(scope_on("/mnt/data/nested/x", "/mnt/data/nested", {}, no_fold).kind == Kind::below);
    // the mount point itself is the nested unit's whole volume
    CHECK(scope_on("/mnt/data/nested", "/mnt/data", prune, no_fold).kind == Kind::none);
    CHECK(scope_on("/mnt/data/nested", "/mnt/data/nested", {}, no_fold).kind == Kind::whole_volume);
    // a directory that holds the nested mount is a subtree of this unit and the whole of the nested one
    CHECK(scope_on("/mnt/data/a", "/mnt/data", {"/mnt/data/a/b"}, no_fold).kind == Kind::below);
    CHECK(scope_on("/mnt/data/a", "/mnt/data/a/b", {}, no_fold).kind == Kind::whole_volume);
    // a sibling that merely shares a prefix with the mount is this unit's
    CHECK(scope_on("/mnt/data/nested2", "/mnt/data", prune, no_fold).kind == Kind::below);
}

TEST_CASE("imprint exclusions: the fold decides which spelling is the same directory", "[imprint][exclusions]") {
    using Kind = ExclusionScope::Kind;
    CHECK(scope_on("/MNT/Data/X", "/mnt/data", {}, toy_fold).kind == Kind::below);
    CHECK(scope_on("/MNT/Data/X", "/mnt/data", {}, toy_fold).components == std::vector<std::string>{"X"});
    CHECK(scope_on("/MNT/DATA", "/mnt/data", {}, toy_fold).kind == Kind::whole_volume);
    CHECK(scope_on("/mnt/data/NESTED/x", "/mnt/data", {"/mnt/data/nested"}, toy_fold).kind == Kind::none);
    // byte-exact: another case is another directory
    CHECK(scope_on("/MNT/data/x", "/mnt/data", {}, no_fold).kind == Kind::none);
}
