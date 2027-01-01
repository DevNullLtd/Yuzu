/**
 * test_processes_filters.cpp -- the listing filters of the processes plugin
 * (processes_filters.hpp): parsing, one process against them, and the hashed row's read order.
 */

#include <catch2/catch_test_macros.hpp>

#include <proc_status_parsers.hpp>
#include <processes_detail_rows.hpp>
#include <processes_filters.hpp>
#include <processes_rows.hpp> // keep_listed_row
#ifdef _WIN32
#include <processes_name_equal_win.hpp>
#endif

#include <map>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pf = yuzu::processes;
using V = pf::FilterVerdict;

namespace {

using Params = std::map<std::string, std::string, std::less<>>;

auto parse(const Params& params, std::span<const std::string_view> taken) {
    return pf::parse_filters(
        [&params](std::string_view key) -> std::string_view {
            const auto found = params.find(key);
            return found == params.end() ? std::string_view{} : std::string_view{found->second};
        },
        taken);
}

/// The filters of parameters that parse, over every key.
pf::Filters filters(const Params& params) {
    const auto parsed = parse(params, pf::kFilterKeys);
    REQUIRE(parsed.has_value());
    return *parsed;
}

const std::string kDigest(64, 'a');

pf::Subject shell() {
    pf::Subject s;
    s.pid = 4321;
    s.name = "BashHelper";
    s.owner_id = "1001";
    s.owner_name = "alice";
    s.path = "/Usr/Bin/bash";
    s.sha256 = kDigest;
    s.age_seconds = 60;
    return s;
}

} // namespace

TEST_CASE("processes filters: no filter parameter matches every process", "[processes][agent]") {
    const auto none = filters({});
    CHECK(pf::matches(none, shell()) == V::yes);
    CHECK(pf::matches(none, pf::Subject{}) == V::yes);
    CHECK(pf::matches(filters({{"pid", ""}, {"user", ""}}), pf::Subject{}) == V::yes);
}

TEST_CASE("processes filters: an action refuses the keys it does not take", "[processes][agent]") {
    const auto refusal = [](std::span<const std::string_view> taken, const char* key,
                            const char* value) {
        const auto parsed = parse({{key, value}}, taken);
        return parsed ? std::string{} : parsed.error();
    };
    for (const char* key : {"user", "path", "sha256", "min_age", "kind"})
        CHECK(refusal(pf::kListFilters, key, "1") ==
              std::string{"error|filter_not_supported|"} + key);
    for (const char* key : {"pid", "user", "path", "sha256", "min_age", "kind"})
        CHECK(refusal(pf::kQueryFilters, key, "1") ==
              std::string{"error|filter_not_supported|"} + key);
    for (const char* key : {"user", "min_age", "kind"})
        CHECK(refusal(pf::kHashedFilters, key, "1") ==
              std::string{"error|filter_not_supported|"} + key);
    for (const char* key : {"path", "sha256", "kind"})
        CHECK(refusal(pf::kDetailFilters, key, "1") ==
              std::string{"error|filter_not_supported|"} + key);
    for (const char* key : {"name", "user", "min_age"})
        CHECK(refusal(pf::kOpenFilesFilters, key, "1") ==
              std::string{"error|filter_not_supported|"} + key);
    for (const char* key : {"pid", "path", "sha256", "kind"})
        CHECK(refusal(pf::kOpenFilesFilters, key, "").empty()); // an empty value is unset
    CHECK(refusal(pf::kOpenFilesFilters, "kind", "pipe").empty());
    CHECK(refusal(pf::kListFilters, "name", "x").empty());
    CHECK(refusal(pf::kDetailFilters, "user", "x").empty());
    // A refused key is named even beside a value that would not parse.
    CHECK(parse({{"pid", "x"}, {"sha256", "x"}}, pf::kListFilters).error() ==
          "error|filter_not_supported|sha256");
}

TEST_CASE("processes filters: a value that does not parse names its key", "[processes][agent]") {
    const auto error = [](const char* key, std::string value) {
        const auto parsed = parse({{key, std::move(value)}}, pf::kFilterKeys);
        return parsed ? std::string{} : parsed.error();
    };
    for (const char* pid : {"x", "-1", "12a", " 12", "4294967296"})
        CHECK(error("pid", pid) == "error|filter_invalid|pid");
    for (const std::string& digest :
         {std::string(63, 'a'), std::string(65, 'a'), std::string(63, 'a') + "g"})
        CHECK(error("sha256", digest) == "error|filter_invalid|sha256");
    for (const char* age : {"-1", "soon", "1.5", "60s"})
        CHECK(error("min_age", age) == "error|filter_invalid|min_age");
    CHECK(error("user", std::string(pf::kMaxUserFilterBytes + 1, 'u')) ==
          "error|filter_invalid|user");
    CHECK(error("user", std::string(pf::kMaxUserFilterBytes, 'u')).empty());
    for (const auto& [key, cap] : {std::pair{"name", pf::kMaxNameFilterBytes},
                                   std::pair{"path", pf::kMaxPathFilterBytes}}) {
        CHECK(error(key, std::string(cap + 1, 'n')) == std::string{"error|filter_invalid|"} + key);
        CHECK(error(key, std::string(cap, 'n')).empty());
    }
    for (const char* kind : {"files", "", "FILE ", "map", "Mapped", "sock", "Socket", "PIPE", "Directory"}) {
        INFO(kind);
        CHECK(error("kind", kind) == (std::string_view{kind}.empty() ? "" : "error|filter_invalid|kind"));
    }
    for (const char* kind : {"file", "directory", "pipe", "socket", "device", "other", "mapped"})
        CHECK(error("kind", kind).empty());
    CHECK(filters({{"kind", "socket"}}).kind == "socket");
    CHECK(error("pid", "4294967295").empty());
    CHECK(error("sha256", std::string(64, 'F')).empty());
    CHECK(error("min_age", "0").empty());
}

TEST_CASE("processes filters: pid is exact, name and path are substrings without case",
          "[processes][agent]") {
    CHECK(pf::matches(filters({{"pid", "4321"}}), shell()) == V::yes);
    CHECK(pf::matches(filters({{"pid", "432"}}), shell()) == V::no);
    CHECK(pf::matches(filters({{"name", "shhel"}}), shell()) == V::yes);
    CHECK(pf::matches(filters({{"name", "zsh"}}), shell()) == V::no);
    CHECK(pf::matches(filters({{"path", "USR/bin"}}), shell()) == V::yes);
    CHECK(pf::matches(filters({{"path", "/opt"}}), shell()) == V::no);
    CHECK(pf::matches(filters({{"sha256", std::string(64, 'A')}}), shell()) == V::yes);
    CHECK(pf::matches(filters({{"sha256", std::string(64, 'b')}}), shell()) == V::no);
}

TEST_CASE("processes filters: a name may be cut only at a length its source cuts at",
          "[processes][agent]") {
    using S = pf::NameSource;
    const auto cut = [](std::size_t bytes, S source) {
        return pf::may_be_cut(std::string(bytes, 'a'), source);
    };
    CHECK(cut(15, S::linux_comm));
    CHECK_FALSE(cut(14, S::linux_comm));
    CHECK_FALSE(cut(16, S::linux_comm));
    CHECK_FALSE(pf::may_be_cut("kworker/u16:3-events_unbound", S::linux_comm));
    CHECK(pf::may_be_cut("seven\\eight-nine", S::linux_comm)); // 15 bytes before the escape
    CHECK_FALSE(pf::may_be_cut("a\\b", S::linux_comm));

    CHECK(cut(16, S::macos_listing));
    CHECK_FALSE(cut(15, S::macos_listing));
    CHECK_FALSE(pf::may_be_cut("/usr/bin/resolve", S::macos_listing)); // 16 bytes, but a path

    for (const std::size_t bytes : {15u, 16u, 31u, 32u})
        CHECK(cut(bytes, S::macos_detail));
    for (const std::size_t bytes : {14u, 20u, 30u, 33u})
        CHECK_FALSE(cut(bytes, S::macos_detail));
    CHECK(pf::may_be_cut("seventeen\\n-bytes", S::macos_detail));

    for (const std::size_t bytes : {15u, 16u, 31u, 32u})
        CHECK_FALSE(cut(bytes, S::windows));
}

TEST_CASE("processes filters: a macOS listing name is not completed from a later read of its pid",
          "[processes][agent]") {
    const auto run = [](pf::NameSource source, bool still_listed) {
        pf::Subject s = shell();
        s.name = "systemd-resolve";
        s.name_may_be_cut = true;
        std::string uncut;
        int reads = 0;
        pf::name_from_image(
            s, *s.name, filters({{"name", "resolved"}}), source,
            [&reads] {
                ++reads;
                return std::string{"/usr/lib/systemd/systemd-resolved"};
            },
            [still_listed] { return still_listed; }, uncut);
        return std::pair{reads, std::string{s.uncut_name.value_or("")}};
    };
    CHECK(run(pf::NameSource::linux_comm, true) == std::pair{1, std::string{"systemd-resolved"}});
    CHECK(run(pf::NameSource::linux_comm, false) == std::pair{1, std::string{}});
    CHECK(run(pf::NameSource::macos_listing, true) == std::pair{0, std::string{}});
}

TEST_CASE("processes filters: a name the kernel may have cut does not rule its process out",
          "[processes][agent]") {
    const auto judged = [](const char* wanted, const char* name,
                           pf::NameSource source = pf::NameSource::linux_comm) {
        pf::Subject s = shell();
        s.name = name;
        s.name_may_be_cut = pf::may_be_cut(name, source);
        return pf::matches(filters({{"name", wanted}}), s);
    };
    CHECK(judged("systemd-resolved", "systemd-resolve") == V::unevaluated); // 15 bytes held
    CHECK(judged("SYSTEMD-RESOLVED", "Systemd-Resolve") == V::unevaluated);
    CHECK(judged("systemd-resolve", "systemd-resolve") == V::yes);
    CHECK(judged("systemd-resolv", "systemd-resolv") == V::yes);
    CHECK(judged("systemd-resolved", "systemd-resolv") == V::no); // 14 bytes are whole
    CHECK(judged("systemd-resolved", "systemd-networ") == V::no); // 14 bytes are whole
    CHECK(judged("systemd-resolved", "systemd-network") == V::unevaluated); // no image was read
    CHECK(judged("systemd-resolved", "systemd-resolve", pf::NameSource::windows) == V::no);
    CHECK(judged("sshd", "nginx") == V::no);

    // The value starts inside the kept name and goes on past the cut.
    CHECK(judged("resolved", "systemd-resolve") == V::unevaluated);
    CHECK(judged("shell-calendar-server", "gnome-shell-cal") == V::unevaluated);
    CHECK(judged("nginx", "systemd-timesyn") == V::unevaluated); // one byte in common is enough
    CHECK(judged("cron", "systemd-timesyn") == V::unevaluated); // it can lie wholly after the cut

    // The same text against a name that is whole.
    CHECK(judged("resolved", "systemd-resolv") == V::no); // 14 bytes
    CHECK(judged("bound-worker", "kworker/u16:3-events_unbound") == V::no);
    CHECK(judged("resolved", "/usr/bin/resolve", pf::NameSource::macos_listing) == V::no);
    CHECK(judged("resolved", "com.example.xresolve", pf::NameSource::macos_detail) == V::no);
}

TEST_CASE("processes filters: a name cut inside a UTF-8 character does not rule its process out",
          "[processes][agent]") {
    const auto judged = [](const char* wanted, const char* name,
                           pf::NameSource source = pf::NameSource::linux_comm) {
        pf::Subject s = shell();
        s.name = name;
        s.name_may_be_cut = pf::may_be_cut(name, source);
        return pf::matches(filters({{"name", wanted}}), s);
    };
    // As /proc status keeps it, and as sanitize_comm and scrub_wire_bytes write it.
    CHECK(judged("caf\xC3\xA9-menu", "app-bar-de-caf\xC3") == V::unevaluated);
    CHECK(judged("caf\xC3\xA9-menu", "app-bar-de-caf_") == V::unevaluated);
    CHECK(judged("caf\xC3\xA9-menu", "apps-bar-de-caf?", pf::NameSource::macos_listing) ==
          V::unevaluated);
    // Two and three bytes of the character are left.
    CHECK(judged("x\xE2\x82\xAC-rate", "app-bar-de-zx__") == V::unevaluated);
    CHECK(judged("x\xF0\x9F\x98\x80-menu", "app-bar-de-x___") == V::unevaluated);
    // The value begins with the split character.
    CHECK(judged("\xC3\xA9-menu", "app-bar-de-caf_") == V::unevaluated);
    CHECK(judged("menu", "app-bar-de-caf_") == V::unevaluated);
}

TEST_CASE("processes filters: user is the owner id or the account name", "[processes][agent]") {
    using R = pf::NameRule;
    const auto posix = [](const char* user, const pf::Subject& s) {
        return pf::matches(filters({{"user", user}}), s, R::posix);
    };
    CHECK(posix("1001", shell()) == V::yes);
    CHECK(posix("alice", shell()) == V::yes);
    CHECK(posix("Alice", shell()) == V::no);
    CHECK(posix("bob", shell()) == V::no);

    pf::Subject windows = shell();
    windows.owner_id = "S-1-5-21-1-2-3-1001";
    windows.owner_name = "DESK\\Alice";
    const auto win = [&windows](const char* user) {
        return pf::matches(filters({{"user", user}}), windows, R::windows);
    };
    CHECK(win("S-1-5-21-1-2-3-1001") == V::yes);
    CHECK(win("desk\\alice") == V::yes);
    CHECK(win("alice") == V::yes);
    CHECK(win("desk") == V::no);
    CHECK(win("S-1-5-18") == V::no);
}

TEST_CASE("processes filters: a user that is an id is compared by value", "[processes][agent]") {
    using R = pf::NameRule;
    const auto judged = [](const char* user, const char* owner_id, R rule) {
        pf::Subject s = shell();
        s.owner_id = owner_id;
        return pf::matches(filters({{"user", user}}), s, rule);
    };
    CHECK(judged("0", "0", R::posix) == V::yes);
    CHECK(judged("00", "0", R::posix) == V::yes);
    CHECK(judged("0501", "501", R::posix) == V::yes);
    CHECK(judged("1", "0", R::posix) == V::no);
    CHECK(judged("S-1-5-18", "S-1-5-18", R::windows) == V::yes);
    CHECK(judged("S-1-5-018", "S-1-5-18", R::windows) == V::yes);
    CHECK(judged("s-1-5-18", "S-1-5-18", R::windows) == V::yes);
    CHECK(judged("S-1-5-19", "S-1-5-18", R::windows) == V::no);
    CHECK(judged("S-1-5", "S-1-5-18", R::windows) == V::no);
}

TEST_CASE("processes filters: a user the shell resolved to an id is compared by value",
          "[processes][agent]") {
    using R = pf::NameRule;
    const auto judged = [](const char* user, const char* resolved, std::optional<const char*> name,
                           const char* owner_id, R rule) {
        pf::Filters f = filters({{"user", user}});
        if (resolved)
            f.user_id = resolved;
        pf::Subject s = shell();
        s.owner_id = owner_id;
        s.owner_name = name ? std::optional<std::string_view>{*name} : std::nullopt;
        return pf::matches(f, s, rule);
    };
    // An owner no account has is judged yes or no under a resolved name, not left unevaluated.
    CHECK(judged("alice", "1001", std::nullopt, "1001", R::posix) == V::yes);
    CHECK(judged("alice", "1001", std::nullopt, "1002", R::posix) == V::no);
    CHECK(judged("alice", "1001", "somebody-else", "1001", R::posix) == V::yes); // by id
    CHECK(judged("alice", "0501", std::nullopt, "501", R::posix) == V::yes);
    CHECK(judged("desk\\alice", "S-1-5-21-1-2-3-1001", std::nullopt, "S-1-5-21-1-2-3-1001",
                 R::windows) == V::yes);
    CHECK(judged("alice", "S-1-5-21-1-2-3-1001", std::nullopt, "S-1-5-21-1-2-3-1002",
                 R::windows) == V::no);
    // Not resolved: the name comparison stands, and an owner with no name is unevaluated.
    CHECK(judged("alice", nullptr, std::nullopt, "1001", R::posix) == V::unevaluated);
    CHECK(judged("alice", nullptr, "alice", "1001", R::posix) == V::yes);
    // An owner whose id was not read cannot be judged either way.
    pf::Filters f = filters({{"user", "alice"}});
    f.user_id = "1001";
    CHECK(pf::matches(f, pf::Subject{}) == V::unevaluated);
}

TEST_CASE("processes filters: a Windows account name is compared without ASCII case only",
          "[processes][agent]") {
    pf::Subject s = shell();
    s.owner_id = "S-1-5-21-1-2-3-1002";
    const auto win = [&s](const char* user) {
        return pf::matches(filters({{"user", user}}), s, pf::NameRule::windows);
    };
    s.owner_name = "CORP\\MULLER";
    CHECK(win("muller") == V::yes);
    s.owner_name = "CORP\\M\xC3\x9CLLER";   // a capital U with diaeresis, in UTF-8
    CHECK(win("m\xC3\xBCller") == V::no);   // the small letter is another byte pair
    CHECK(win("m\xC3\x9Cller") == V::yes);
}

TEST_CASE("processes filters: a Windows account name is compared by the comparator it is given",
          "[processes][agent]") {
    pf::Subject s = shell();
    s.owner_id = "S-1-5-21-1-2-3-1002";
    s.owner_name = "CORP\\Muller";
    const auto judged = [&s](const char* user, pf::NameEqual equal) {
        return pf::matches(filters({{"user", user}}), s, pf::NameRule::windows, equal);
    };
    const pf::NameEqual never = [](std::string_view, std::string_view) { return false; };
    const pf::NameEqual always = [](std::string_view, std::string_view) { return true; };
    CHECK(judged("muller", pf::ascii_name_equal) == V::yes);
    CHECK(judged("MULLER", pf::ascii_name_equal) == V::yes);
    CHECK(judged("muller", never) == V::no);
    CHECK(judged("anyone", always) == V::yes);

    // The comparator sees the whole name and the part after the domain, each against the value.
    static std::vector<std::pair<std::string, std::string>> seen;
    seen.clear();
    const pf::NameEqual recording = [](std::string_view a, std::string_view b) {
        seen.emplace_back(std::string{a}, std::string{b});
        return false;
    };
    CHECK(judged("Muller", recording) == V::no);
    REQUIRE(seen.size() == 2);
    CHECK(seen[0] == std::pair<std::string, std::string>{"CORP\\Muller", "Muller"});
    CHECK(seen[1] == std::pair<std::string, std::string>{"Muller", "Muller"});

    // A POSIX owner is compared exactly and the comparator is not asked.
    seen.clear();
    s.owner_name = "alice";
    CHECK(pf::matches(filters({{"user", "alice"}}), s, pf::NameRule::posix, recording) == V::yes);
    CHECK(seen.empty());
}

#ifdef _WIN32
TEST_CASE("processes filters: the Windows comparator folds case as the OS does", "[processes][agent]") {
    CHECK(pf::win_name_equal("MULLER", "muller"));
    CHECK_FALSE(pf::win_name_equal("muller", "mueller"));
    // A capital U with diaeresis and its small letter are one letter to the OS, two to an ASCII fold.
    CHECK(pf::win_name_equal("M\xC3\x9CLLER", "m\xC3\xBCller"));
    CHECK_FALSE(pf::ascii_name_equal("M\xC3\x9CLLER", "m\xC3\xBCller"));
    CHECK(pf::win_name_equal("", ""));
    CHECK_FALSE(pf::win_name_equal("a", ""));
    CHECK_FALSE(pf::win_name_equal("\xFF", "\xFF")); // not UTF-8: equal to nothing
}
#endif

TEST_CASE("processes filters: a column that was not read is unevaluated", "[processes][agent]") {
    pf::Subject bare;
    bare.pid = 7;
    for (const Params& params : {Params{{"name", "x"}}, Params{{"path", "x"}},
                                 Params{{"sha256", kDigest}}, Params{{"user", "alice"}},
                                 Params{{"min_age", "1"}}})
        CHECK(pf::matches(filters(params), bare) == V::unevaluated);
    // A no from another filter settles it.
    CHECK(pf::matches(filters({{"pid", "8"}, {"user", "alice"}}), bare) == V::no);

    // The owner is known and its name is not: a name filter waits for it, an id filter does not.
    pf::Subject unnamed = shell();
    unnamed.owner_name.reset();
    CHECK(pf::matches(filters({{"user", "alice"}}), unnamed, pf::NameRule::posix) ==
          V::unevaluated);
    CHECK(pf::matches(filters({{"user", "1001"}}), unnamed, pf::NameRule::posix) == V::yes);
    CHECK(pf::matches(filters({{"user", "1002"}}), unnamed, pf::NameRule::posix) == V::no);
    CHECK(pf::matches(filters({{"user", "alice"}}), unnamed, pf::NameRule::windows) ==
          V::unevaluated);
}

TEST_CASE("processes filters: min_age includes its boundary second", "[processes][agent]") {
    CHECK(pf::matches(filters({{"min_age", "59"}}), shell()) == V::yes);
    CHECK(pf::matches(filters({{"min_age", "60"}}), shell()) == V::yes);
    CHECK(pf::matches(filters({{"min_age", "61"}}), shell()) == V::no);
    // The answer is a function of its arguments alone.
    const auto f = filters({{"min_age", "60"}, {"name", "bash"}});
    CHECK(pf::matches(f, shell()) == pf::matches(f, shell()));
}

TEST_CASE("processes filters: a listing's provenance names what it could not read",
          "[processes][agent]") {
    CHECK(pf::listing_provenance(false, 0).empty());
    CHECK(pf::listing_provenance(true, 0) == "processes:exe_unreadable");
    CHECK(pf::listing_provenance(false, 3) == "processes:filter_unevaluated");
    CHECK(pf::listing_provenance(true, 3) == "processes:exe_unreadable,filter_unevaluated");
}

TEST_CASE("processes filters: query says not found only when every process was judged",
          "[processes][agent]") {
    struct Case {
        std::size_t matched, unevaluated;
        std::string_view row;
        int rc;
    };
    const Case cases[] = {
        {0, 0, "found|false", 0},
        {1, 0, "found|true", 0},
        {2, 3, "found|true", 0},
        {0, 1, "error|filter_unevaluated|name", 1},
    };
    for (const Case& c : cases) {
        INFO(c.matched << " matched, " << c.unevaluated << " unevaluated");
        const auto answer = pf::query_answer(c.matched, c.unevaluated);
        CHECK(answer.row == c.row);
        CHECK(answer.rc == c.rc);
    }
}

namespace {

/// Three callables that record their calls and answer as told.
struct Reads {
    std::string path{"/usr/bin/bash"};
    std::string hash = kDigest;
    bool drop_path{false};
    std::string settled_hash;
    bool no_image = false;
    std::vector<std::string> calls;

    pf::HashedRow judge(const pf::Filters& f) {
        pf::Subject listed;
        listed.pid = 4321;
        listed.name = "bash";
        listed.no_image = no_image;
        return pf::judge_hashed_row(
            f, listed,
            [this] {
                calls.push_back("resolve");
                return path;
            },
            [this](const std::string&) {
                calls.push_back("hash");
                return hash;
            },
            [this](std::string& p, std::string& h) {
                calls.push_back("settle");
                if (drop_path)
                    p.clear();
                if (!settled_hash.empty())
                    h = settled_hash;
            });
    }
};

using Calls = std::vector<std::string>;

} // namespace

TEST_CASE("judge_hashed_row: with no filter the three reads run once, in order",
          "[processes][agent]") {
    Reads reads;
    const auto row = reads.judge({});
    CHECK(reads.calls == Calls{"resolve", "hash", "settle"});
    CHECK(row.verdict == V::yes);
    CHECK(row.path == "/usr/bin/bash");
    CHECK(row.hash == kDigest);

    Reads unresolved;
    unresolved.path.clear();
    unresolved.hash.clear();
    CHECK(unresolved.judge({}).verdict == V::yes);
}

TEST_CASE("judge_hashed_row: a pid or name that does not match makes no read",
          "[processes][agent]") {
    Reads by_pid;
    CHECK(by_pid.judge(filters({{"pid", "1"}})).verdict == V::no);
    CHECK(by_pid.calls.empty());
    Reads by_name;
    CHECK(by_name.judge(filters({{"name", "zsh"}, {"sha256", kDigest}})).verdict == V::no);
    CHECK(by_name.calls.empty());
}

TEST_CASE("judge_hashed_row: a resolved path that does not match is not hashed",
          "[processes][agent]") {
    Reads reads;
    CHECK(reads.judge(filters({{"path", "/opt/"}})).verdict == V::no);
    CHECK(reads.calls == Calls{"resolve"});
}

TEST_CASE("judge_hashed_row: the verdict is over what settle left", "[processes][agent]") {
    Reads dropped;
    dropped.drop_path = true;
    CHECK(dropped.judge(filters({{"path", "bash"}})).verdict == V::unevaluated);

    Reads replaced;
    replaced.settled_hash = "hash_unavailable:pid_reused";
    CHECK(replaced.judge(filters({{"sha256", kDigest}})).verdict == V::unevaluated);

    Reads unresolved;
    unresolved.path.clear();
    unresolved.hash.clear();
    CHECK(unresolved.judge(filters({{"path", "bash"}})).verdict == V::unevaluated);
    CHECK(unresolved.judge(filters({{"sha256", kDigest}})).verdict == V::unevaluated);

    Reads whole;
    const auto row = whole.judge(
        filters({{"pid", "4321"}, {"name", "BASH"}, {"path", "usr"}, {"sha256", kDigest}}));
    CHECK(row.verdict == V::yes);
    CHECK(row.path == "/usr/bin/bash");
    CHECK(row.hash == kDigest);
    CHECK(Reads{}.judge(filters({{"sha256", std::string(64, 'b')}})).verdict == V::no);
}

TEST_CASE("status_name: the comm of a Name: line, byte for byte", "[processes][agent]") {
    using yuzu::shared::status_name;
    CHECK_FALSE(status_name("PPid:\t1").has_value());
    CHECK_FALSE(status_name("").has_value());
    CHECK_FALSE(status_name("State:\tS").has_value());
    CHECK(status_name("Name:\tsystemd") == "systemd"); // exactly one tab is removed
    CHECK(status_name("Name:\t  x") == "  x");         // leading spaces are the name's
    CHECK(status_name("Name:\t\tx") == "\tx");        // so is a second tab
    REQUIRE(status_name("Name:\t").has_value());       // an empty name is not nullopt
    CHECK(status_name("Name:\t")->empty());
    CHECK(status_name("Name:\tx  ") == "x  "); // trailing spaces are kept
}

TEST_CASE("status_name: a 15-byte comm that starts with a space is still cut-name, not ruled out",
          "[processes][agent]") {
    const auto name = yuzu::shared::status_name("Name:\t abcdefghijklmn");
    REQUIRE(name.has_value());
    CHECK(name->size() == 15);
    CHECK(pf::may_be_cut(*name, pf::NameSource::linux_comm));

    pf::Subject s;
    s.name = *name;
    s.name_may_be_cut = pf::may_be_cut(*name, pf::NameSource::linux_comm);
    CHECK(pf::matches(filters({{"name", "mnop"}}), s) == V::unevaluated);

    // The stripped 14-byte form reads as a whole name and rules the process out: the defect.
    pf::Subject stripped;
    stripped.name = std::string_view{"abcdefghijklmn"};
    stripped.name_may_be_cut = pf::may_be_cut(*stripped.name, pf::NameSource::linux_comm);
    CHECK(pf::matches(filters({{"name", "mnop"}}), stripped) == V::no);
}

TEST_CASE("uncut_from_image: the image's file name when it starts with the kept name",
          "[processes][agent]") {
    CHECK(pf::uncut_from_image("systemd-timesyn", "/usr/lib/systemd/systemd-timesyncd") ==
          "systemd-timesyncd");
    CHECK(pf::uncut_from_image("systemd-timesyn", "/usr/lib/systemd/systemd-timesyncd (deleted)") ==
          "systemd-timesyncd");
    CHECK(pf::uncut_from_image("abcdefghijklmno", "abcdefghijklmno") == "abcdefghijklmno");
    // A cut inside a UTF-8 character: the kept name holds one stand-in for each byte left.
    CHECK(pf::uncut_from_image("app-bar-de-caf_", "/opt/app-bar-de-caf\xC3\xA9-menu") ==
          "app-bar-de-caf\xC3\xA9-menu");
    CHECK(pf::uncut_from_image("app-bar-de-zx__", "/opt/app-bar-de-zx\xE2\x82\xAC-rate") ==
          "app-bar-de-zx\xE2\x82\xAC-rate");
    CHECK(pf::uncut_from_image("app-bar-de-caf?", "/opt/app-bar-de-caf\xC3\xA9-menu").has_value());
    // The kept name as /proc status holds it: the lead byte of the character, unchanged.
    CHECK(pf::uncut_from_image("app-bar-de-caf\xC3", "/opt/app-bar-de-caf\xC3\xA9-menu") ==
          "app-bar-de-caf\xC3\xA9-menu");
    // The image is another file: a script and its interpreter, or a name the process set.
    CHECK_FALSE(pf::uncut_from_image("myscript-runner", "/usr/bin/python3").has_value());
    CHECK_FALSE(pf::uncut_from_image("systemd-timesyn", "/usr/lib/systemd/systemd-networkd")
                    .has_value());
    CHECK_FALSE(pf::uncut_from_image("systemd-timesyn", "").has_value());
    CHECK_FALSE(pf::uncut_from_image("systemd-timesyn", "/usr/lib/systemd/").has_value());
    CHECK_FALSE(pf::uncut_from_image("", "/usr/bin/x").has_value());
    // A name that is only stand-ins is no prefix to speak of.
    CHECK_FALSE(pf::uncut_from_image("___", "/usr/bin/abc").has_value());
}

TEST_CASE("processes filters: a cut name is judged against the image's name",
          "[processes][agent]") {
    const auto judged = [](const char* wanted, const char* image, bool no_image = false) {
        pf::Subject s = shell();
        s.name = "systemd-timesyn";
        s.name_may_be_cut = true;
        s.no_image = no_image;
        const auto whole = pf::uncut_from_image(*s.name, image);
        std::string held = whole.value_or("");
        if (whole)
            s.uncut_name = held;
        return pf::matches(filters({{"name", wanted}}), s);
    };
    CHECK(judged("timesyncd", "/usr/lib/systemd/systemd-timesyncd") == V::yes); // after the cut
    CHECK(judged("SYSTEMD-TIMESYNCD", "/usr/lib/systemd/systemd-timesyncd") == V::yes);
    CHECK(judged("timesyn", "/usr/lib/systemd/systemd-timesyncd") == V::yes);
    CHECK(judged("nginx", "/usr/lib/systemd/systemd-timesyncd") == V::no);
    CHECK(judged("networkd", "/usr/lib/systemd/systemd-timesyncd") == V::no);
    // A script whose image is its interpreter says nothing about the name.
    CHECK(judged("timesyncd", "/usr/bin/python3") == V::unevaluated);
    CHECK(judged("nginx", "/usr/bin/python3") == V::unevaluated);
    CHECK(judged("timesyn", "/usr/bin/python3") == V::yes); // the kept name holds it
    // No image to read: only a value that runs past the cut is left open.
    CHECK(judged("timesyncd", "", true) == V::unevaluated);
    CHECK(judged("nginx", "", true) == V::unevaluated); // one byte in common is enough
    CHECK(judged("cron", "", true) == V::no);

    // The kept name is whole: the image is not consulted.
    pf::Subject whole = shell();
    whole.name = "sshd";
    whole.name_may_be_cut = false;
    CHECK(pf::matches(filters({{"name", "sshd-session"}}), whole) == V::no);
}

TEST_CASE("not_listed: a listing the OS did not give is answered with its cause",
          "[processes][agent]") {
    const auto denied = pf::not_listed(13, 0);
    REQUIRE(denied.has_value());
    CHECK(denied->row == "error|not_listed|os_error_13");
    CHECK(denied->provenance == "processes:not_listed:os_error_13");

    const auto none = pf::not_listed(0, 0);
    REQUIRE(none.has_value());
    CHECK(none->row == "error|not_listed|empty");
    CHECK(none->provenance == "processes:not_listed:empty");

    CHECK_FALSE(pf::not_listed(0, 1).has_value());
    CHECK_FALSE(pf::not_listed(0, 400).has_value());

    const auto both = pf::not_listed(5, 2); // the error wins over a non-empty vector
    REQUIRE(both.has_value());
    CHECK(both->row == "error|not_listed|os_error_5");

    CHECK(denied->row.rfind("found|", 0) == std::string::npos);
    CHECK(none->row.rfind("found|", 0) == std::string::npos);
}

TEST_CASE("not_listed: the causes are the tokens detail reports", "[processes][agent]") {
    using yuzu::shared::ListFault;
    const std::string os_error{pf::list_fault_token(ListFault::os_error)};
    const std::string empty{pf::list_fault_token(ListFault::empty)};
    CHECK(pf::not_listed(1, 0)->row == "error|not_listed|" + os_error + "_1");
    CHECK(pf::not_listed(0, 0)->row == "error|not_listed|" + empty);
}

TEST_CASE("judge_hashed_row: a process with no image does not match a path or sha256 filter",
          "[processes][agent]") {
    Reads kthread;
    kthread.no_image = true;
    kthread.path.clear();
    kthread.hash.clear();
    CHECK(kthread.judge(filters({{"path", "bash"}})).verdict == V::no);
    CHECK(kthread.judge(filters({{"sha256", kDigest}})).verdict == V::no);
    CHECK(kthread.judge(filters({{"name", "bash"}, {"path", "usr"}})).verdict == V::no);
    CHECK(kthread.calls.empty()); // nothing was resolved, hashed or settled

    // The filters it can answer still decide it, and with no image filter it is listed.
    CHECK(kthread.judge(filters({{"pid", "4321"}})).verdict == V::yes);
    CHECK(kthread.judge(filters({{"pid", "1"}, {"path", "x"}})).verdict == V::no);
    CHECK(kthread.judge({}).verdict == V::yes);
    CHECK(kthread.calls.empty());

    // An image that could not be read is not a missing image: it stays unevaluated.
    Reads unread;
    unread.path.clear();
    unread.hash.clear();
    CHECK(unread.judge(filters({{"path", "bash"}})).verdict == V::unevaluated);
}

TEST_CASE("matches: a subject with no image is ruled out by a path or sha256 filter",
          "[processes][agent]") {
    pf::Subject s;
    s.pid = 2;
    s.name = "kthreadd";
    s.no_image = true;
    CHECK(pf::matches(filters({{"path", "/"}}), s) == V::no);
    CHECK(pf::matches(filters({{"sha256", kDigest}}), s) == V::no);
    CHECK(pf::matches(filters({{"name", "kthreadd"}}), s) == V::yes);
}

TEST_CASE("processes rows: a row with no name or a recycled pid is not listed",
          "[processes][agent]") {
    using yuzu::processes::keep_listed_row;
    CHECK_FALSE(keep_listed_row(false, 7, 7));
    CHECK_FALSE(keep_listed_row(false, std::nullopt, std::nullopt));
    CHECK_FALSE(keep_listed_row(true, 7, 8));
    CHECK(keep_listed_row(true, 7, 7));
    CHECK(keep_listed_row(true, std::nullopt, 8));
    CHECK(keep_listed_row(true, 7, std::nullopt));
}
