/**
 * test_dpkg_status_parsers.cpp -- the dpkg status text parser
 * (agents/shared/dpkg_status_parsers.hpp, SAM-45).
 *
 * The parser is pure: the text goes in, the packages come out, so every case runs on every host.
 *
 * Fixture provenance:
 *   - "real capture": tests/unit/fixtures/software-estate/pkgdb/{debian12,ubuntu2404}/status are
 *     verbatim stanzas of the S-7 captures' /var/lib/dpkg/status (Debian 12, dpkg 1.21.23, and
 *     Ubuntu 24.04, dpkg 1.22.6, run in arm64 containers on 2026-11-19), each with the capture's
 *     own `dpkg-query -W` output (inventory.tsv, list.txt) beside it, bytes unchanged.
 *     tests/unit/fixtures/software-estate/pkgdb/provenance.txt has the commands.
 *   - "real status.d capture": tests/unit/fixtures/software-estate/pkgdb/debian12-statusd/status.d/
 *     holds three control files from a minimal Debian 12 image with no shell, byte for byte (no
 *     Status field in any of them). provenance.txt has the image digest and the commands.
 *   - "edited real stanza": a real stanza with ONE line changed in memory. A fresh container has
 *     no half-installed, unpacked, config-files or held package, so those states are built by
 *     editing the Status line of a real stanza and every such case says "edited" in its name.
 *   - everything else is a hostile string built in memory.
 */

#include <catch2/catch_test_macros.hpp>

#include <dpkg_status_parsers.hpp>

#include <cstddef>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

using namespace yuzu::shared;
namespace fs = std::filesystem;

namespace {

std::string read_text(const fs::path& p) {
    REQUIRE(fs::exists(p));
    std::ifstream f(p, std::ios::binary);
    REQUIRE(f.is_open());
    return std::string(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
}

fs::path pkgdb_fixture(std::string_view capture, std::string_view file) {
    return fs::path{YUZU_TEST_FIXTURE_DIR} / "software-estate" / "pkgdb" / capture / file;
}

PkgDbBudget generous() {
    PkgDbBudget b;
    b.rows_left = 50000;
    b.bytes_left = 1ull << 30;
    return b;
}

std::vector<std::string> split(const std::string& s, char sep) {
    std::vector<std::string> out;
    std::string cur;
    std::istringstream ss(s);
    while (std::getline(ss, cur, sep))
        out.push_back(cur);
    return out;
}

std::vector<std::string> lines_of(const std::string& text) {
    std::vector<std::string> out;
    std::istringstream ss(text);
    std::string line;
    while (std::getline(ss, line))
        if (!line.empty())
            out.push_back(line);
    return out;
}

// The stanza of `name` in `status`, as a string (without its blank-line terminator).
std::string stanza_of(const std::string& status, std::string_view name) {
    const std::string key = "Package: " + std::string{name} + "\n";
    const std::size_t at = status.find(key);
    REQUIRE(at != std::string::npos);
    REQUIRE((at == 0 || status[at - 1] == '\n'));
    const std::size_t end = status.find("\n\n", at);
    return status.substr(at, end == std::string::npos ? std::string::npos : end - at);
}

// `stanza` with its Status line replaced.
std::string with_status(std::string stanza, std::string_view status_value) {
    const std::size_t at = stanza.find("\nStatus: ");
    REQUIRE(at != std::string::npos);
    const std::size_t eol = stanza.find('\n', at + 1);
    stanza.replace(at + 1, (eol == std::string::npos ? stanza.size() : eol) - (at + 1),
                   "Status: " + std::string{status_value});
    return stanza;
}

} // namespace

TEST_CASE("dpkg status: real debian12 and ubuntu2404 captures parse to the capture's own dpkg-query "
          "fields",
          "[dpkg][pkgdb]") {
    for (const char* capture : {"debian12", "ubuntu2404"}) {
        INFO(capture);
        const auto status = read_text(pkgdb_fixture(capture, "status"));
        auto b = generous();
        auto parsed = parse_dpkg_status(status, b);
        REQUIRE(parsed.has_value());

        // inventory.tsv: ${Package} \t ${db:Status-Abbrev} \t ${Version} \t ${Architecture} \t ${Maintainer}
        const auto inv = lines_of(read_text(pkgdb_fixture(capture, "inventory.tsv")));
        // list.txt: ${Package}|${Version}|${Maintainer}|${Status}
        const auto list = lines_of(read_text(pkgdb_fixture(capture, "list.txt")));
        REQUIRE(parsed->size() == inv.size());
        REQUIRE(parsed->size() == list.size());

        std::map<std::string, const DpkgPackage*> by_name;
        for (const auto& p : *parsed)
            by_name[p.name] = &p;
        REQUIRE(by_name.size() == parsed->size());

        for (const auto& line : inv) {
            const auto f = split(line, '\t');
            REQUIRE(f.size() == 5);
            const auto it = by_name.find(f[0]);
            REQUIRE(it != by_name.end());
            const DpkgPackage& p = *it->second;
            CHECK(p.version == f[2]);
            CHECK(p.architecture == f[3]);
            CHECK(p.maintainer == f[4]);
            // Status-Abbrev is <want><state><flag-or-space>; for these installed packages "ii ".
            CHECK(f[1] == "ii ");
            CHECK(p.status == "installed");
        }
        for (const auto& line : list) {
            const auto f = split(line, '|');
            REQUIRE(f.size() == 4);
            const DpkgPackage& p = *by_name.at(f[0]);
            CHECK(p.version == f[1]);
            CHECK(p.maintainer == f[2]);
            CHECK(p.want + " " + p.flag + " " + p.status == f[3]);
        }
    }
}

TEST_CASE("dpkg status: real captures carry epoch, Architecture all, Conffiles and Essential",
          "[dpkg][pkgdb]") {
    // The fixture selection is the coverage claim: assert the stanzas it was chosen for are there.
    const auto status = read_text(pkgdb_fixture("debian12", "status"));
    auto b = generous();
    auto parsed = parse_dpkg_status(status, b);
    REQUIRE(parsed.has_value());
    bool epoch = false, all_arch = false;
    for (const auto& p : *parsed) {
        epoch = epoch || p.version.find(':') != std::string::npos;
        all_arch = all_arch || p.architecture == "all";
    }
    CHECK(epoch);
    CHECK(all_arch);
    CHECK(status.find("\nConffiles:\n /") != std::string::npos);
    CHECK(status.find("\nEssential: yes\n") != std::string::npos);
}

TEST_CASE("dpkg status: continuation lines never leak into a field", "[dpkg][pkgdb]") {
    // debconf carries a multi-line Description and Conffiles. A continuation that LOOKS like a field
    // line (leading space) must neither override the real field nor count as a duplicate.
    const auto status = read_text(pkgdb_fixture("debian12", "status"));
    std::string s = stanza_of(status, "debconf");
    s += "\n Version: 99.99\n Status: purge ok installed\n\tMaintainer: Mallory <m@example.org>\n";
    auto b = generous();
    auto parsed = parse_dpkg_status(s + "\n\n", b);
    REQUIRE(parsed.has_value());
    REQUIRE(parsed->size() == 1);
    const DpkgPackage& p = parsed->front();
    CHECK(p.name == "debconf");
    CHECK(p.version == "1.5.82");
    CHECK(p.status == "installed");
    CHECK(p.maintainer == "Debconf Developers <debconf-devel@lists.alioth.debian.org>");
}

TEST_CASE("dpkg status: a file without a trailing blank line still yields its last stanza",
          "[dpkg][pkgdb]") {
    auto status = read_text(pkgdb_fixture("ubuntu2404", "status"));
    auto b1 = generous();
    const auto full = parse_dpkg_status(status, b1);
    REQUIRE(full.has_value());
    while (!status.empty() && status.back() == '\n')
        status.pop_back();
    auto b2 = generous();
    const auto cut = parse_dpkg_status(status, b2);
    REQUIRE(cut.has_value());
    CHECK(cut->size() == full->size());
    CHECK(cut->back().name == full->back().name);
    CHECK(cut->back().maintainer == full->back().maintainer);
}

TEST_CASE("dpkg status: CRLF line ends and '#' comment lines are tolerated", "[dpkg][pkgdb]") {
    auto b = generous();
    auto parsed = parse_dpkg_status(
        "# a comment between stanzas is skipped\r\nPackage: a\r\nStatus: install ok installed\r\n"
        "Version: 1\r\n# and inside one\r\n\r\nPackage: b\nStatus: install ok installed\n",
        b);
    REQUIRE(parsed.has_value());
    REQUIRE(parsed->size() == 2);
    CHECK((*parsed)[0].name == "a");
    CHECK((*parsed)[0].version == "1");
    CHECK((*parsed)[1].name == "b");
}

TEST_CASE("dpkg status: field names match case-insensitively and values are trimmed", "[dpkg][pkgdb]") {
    auto b = generous();
    auto parsed = parse_dpkg_status("package:   x  \nSTATUS: install ok installed\nMAINTAINER:\t Me <m@x> \t\n", b);
    REQUIRE(parsed.has_value());
    REQUIRE(parsed->size() == 1);
    CHECK(parsed->front().name == "x");
    CHECK(parsed->front().maintainer == "Me <m@x>");
}

TEST_CASE("dpkg status: Multi-Arch is same whatever its case, and no other value is; a duplicate is corrupt",
          "[dpkg][pkgdb]") {
    const std::string head = "Package: a\nStatus: install ok installed\n";
    const auto same = [&](const std::string& fields) {
        auto b = generous();
        const auto r = parse_dpkg_status(head + fields, b);
        REQUIRE(r.has_value());
        REQUIRE(r->size() == 1);
        return r->front().multi_arch_same;
    };
    CHECK(same("Multi-Arch: same\n"));
    CHECK(same("Multi-Arch: Same\n")); // dpkg reads the value with strncasecmp
    CHECK(same("Multi-Arch: SAME\n"));
    CHECK(same("MULTI-ARCH:\t same \t\n")); // the field name in another case, the value trimmed
    CHECK_FALSE(same("Multi-Arch: foreign\n"));
    CHECK_FALSE(same("Multi-Arch: allowed\n"));
    CHECK_FALSE(same("Multi-Arch: no\n"));
    CHECK_FALSE(same("Multi-Arch:\n"));
    CHECK_FALSE(same(""));

    auto b = generous();
    const auto twice = parse_dpkg_status(head + "Multi-Arch: same\nmulti-arch: no\n", b);
    REQUIRE_FALSE(twice.has_value());
    CHECK(twice.error() == PkgDbCause::corrupt);
}

TEST_CASE("dpkg status: edited real stanza keeps every state word (half-installed, unpacked, "
          "half-configured, triggers-awaited, triggers-pending, config-files, hold, unknown, reinstreq)",
          "[dpkg][pkgdb]") {
    // EDITED: the Status line of the real debian12 libacl1 stanza is replaced.
    const auto status = read_text(pkgdb_fixture("debian12", "status"));
    const std::string base = stanza_of(status, "libacl1");
    struct Case {
        const char* status;
        const char* want;
        const char* flag;
        const char* state;
    };
    for (const Case& c : {Case{"install ok half-installed", "install", "ok", "half-installed"},
                          Case{"install ok unpacked", "install", "ok", "unpacked"},
                          Case{"install ok half-configured", "install", "ok", "half-configured"},
                          Case{"install ok triggers-awaited", "install", "ok", "triggers-awaited"},
                          Case{"install ok triggers-pending", "install", "ok", "triggers-pending"},
                          Case{"deinstall ok config-files", "deinstall", "ok", "config-files"},
                          Case{"hold ok installed", "hold", "ok", "installed"},
                          Case{"unknown ok installed", "unknown", "ok", "installed"},
                          Case{"install reinstreq installed", "install", "reinstreq", "installed"},
                          Case{"deinstall ok installed", "deinstall", "ok", "installed"}}) {
        INFO(c.status);
        auto b = generous();
        auto parsed = parse_dpkg_status(with_status(base, c.status) + "\n\n", b);
        REQUIRE(parsed.has_value());
        REQUIRE(parsed->size() == 1);
        CHECK(parsed->front().name == "libacl1");
        CHECK(parsed->front().want == c.want);
        CHECK(parsed->front().flag == c.flag);
        CHECK(parsed->front().status == c.state);
    }
}

TEST_CASE("dpkg status: a Status word outside dpkg's vocabulary degrades the whole read, never drops "
          "the package",
          "[dpkg][pkgdb]") {
    // EDITED: the Status line of the real debian12 libacl1 stanza is replaced; its two real
    // siblings stay valid, so the refusal below is the one bad word, not the text as a whole.
    const auto status = read_text(pkgdb_fixture("debian12", "status"));
    const std::string before = stanza_of(status, "libattr1") + "\n\n";
    const std::string after = "\n\n" + stanza_of(status, "libgmp10") + "\n\n";
    const std::string base = stanza_of(status, "libacl1");
    for (const char* bad : {"install ok installeX",            // an unknown state word
                            "install okay installed",          // an unknown flag word
                            "install hold installed",          // `hold` is a want, never a flag
                            "install hold-reinstreq installed",
                            "installed ok installed",          // an unknown want word
                            "install ok triggers-awaiting",    // dpkg's word is triggers-awaited
                            "Install ok installed",            // dpkg writes lowercase only
                            "install OK installed", "install ok Installed"}) {
        INFO(bad);
        const std::string text = before + with_status(base, bad) + after;
        for (const MissingStatus m : {MissingStatus::corrupt, MissingStatus::installed}) {
            auto b = generous();
            const auto r = parse_dpkg_status(text, b, m);
            REQUIRE_FALSE(r.has_value());
            CHECK(r.error() == PkgDbCause::corrupt);
        }
    }
    // The same text with a vocabulary word in each slot is read, so the refusal is the word.
    auto b = generous();
    const auto ok = parse_dpkg_status(before + with_status(base, "install ok installed") + after, b);
    REQUIRE(ok.has_value());
    CHECK(ok->size() == 3);
}

TEST_CASE("dpkg status: edited real stanza with not-installed is skipped", "[dpkg][pkgdb]") {
    const auto status = read_text(pkgdb_fixture("debian12", "status"));
    const std::string removed = with_status(stanza_of(status, "libacl1"), "purge ok not-installed");
    const std::string kept = stanza_of(status, "libattr1");
    auto b = generous();
    auto parsed = parse_dpkg_status(removed + "\n\n" + kept + "\n\n", b);
    REQUIRE(parsed.has_value());
    REQUIRE(parsed->size() == 1);
    CHECK(parsed->front().name == "libattr1");
}

TEST_CASE("dpkg status: a stanza with no Status is the caller's policy (real status.d control files)",
          "[dpkg][pkgdb]") {
    for (const char* name : {"base-files", "netbase", "media-types"}) {
        INFO(name);
        const std::string text = read_text(pkgdb_fixture("debian12-statusd/status.d", name));
        REQUIRE(text.find("\nStatus:") == std::string::npos);
        {
            auto b = generous(); // the default is the status file's: a missing Status is corrupt
            const auto r = parse_dpkg_status(text, b);
            REQUIRE_FALSE(r.has_value());
            CHECK(r.error() == PkgDbCause::corrupt);
            auto b2 = generous();
            const auto strict = parse_dpkg_status(text, b2, MissingStatus::corrupt);
            REQUIRE_FALSE(strict.has_value());
            CHECK(strict.error() == PkgDbCause::corrupt);
        }
        auto b = generous();
        const auto r = parse_dpkg_status(text, b, MissingStatus::installed);
        REQUIRE(r.has_value());
        REQUIRE(r->size() == 1);
        CHECK(r->front().name == name);
        CHECK(r->front().want == "install");
        CHECK(r->front().flag == "ok");
        CHECK(r->front().status == "installed");
    }
    auto b = generous();
    const auto base_files = parse_dpkg_status(read_text(pkgdb_fixture("debian12-statusd/status.d", "base-files")),
                                              b, MissingStatus::installed);
    REQUIRE(base_files.has_value());
    CHECK(base_files->front().version == "12.4+deb12u15");
    CHECK(base_files->front().architecture == "arm64");
    CHECK(base_files->front().maintainer == "Santiago Vila <sanvila@debian.org>");
}

TEST_CASE("dpkg status: MissingStatus::installed changes nothing for a stanza that has a Status",
          "[dpkg][pkgdb]") {
    const auto lenient = [](std::string_view text) {
        auto b = generous();
        return parse_dpkg_status(text, b, MissingStatus::installed);
    };
    // A Status that is present keeps the three-word rule ...
    for (const char* bad : {"Status:\n", "Status: nonsense\n", "Status: install ok\n",
                            "Status: install ok installed extra\n"}) {
        INFO(bad);
        const auto r = lenient(std::string{"Package: a\n"} + bad);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == PkgDbCause::corrupt);
    }
    // ... keeps its own words (a held package is not rewritten to install) ...
    const auto held = lenient("Package: a\nStatus: hold ok installed\n");
    REQUIRE(held.has_value());
    REQUIRE(held->size() == 1);
    CHECK(held->front().want == "hold");
    // ... and `not-installed` is still skipped.
    const auto gone = lenient("Package: a\nStatus: purge ok not-installed\n\nPackage: b\n");
    REQUIRE(gone.has_value());
    REQUIRE(gone->size() == 1);
    CHECK(gone->front().name == "b");
    // Every other refusal is unchanged: no Package, a duplicate field, a NUL byte, a colon-less line.
    for (const char* bad : {"Version: 1\n", "Package: a\nPackage: b\n", "Package: a\nno colon here\n"}) {
        INFO(bad);
        const auto r = lenient(bad);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == PkgDbCause::corrupt);
    }
    const auto nul = lenient(std::string("Package: a\0b\n", 13));
    REQUIRE_FALSE(nul.has_value());
    CHECK(nul.error() == PkgDbCause::corrupt);
}

TEST_CASE("dpkg status: hostile text is corrupt, never partial", "[dpkg][pkgdb]") {
    const std::string ok = "Package: a\nStatus: install ok installed\n";
    const auto corrupt = [](std::string_view text, const char* why) {
        INFO(why);
        auto b = generous();
        const auto r = parse_dpkg_status(text, b);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == PkgDbCause::corrupt);
    };
    corrupt(std::string("Package: a\0b\nStatus: install ok installed\n", 42), "a NUL byte");
    corrupt(ok + "this line has no colon\n", "a line without a colon");
    corrupt(ok + ": value with no name\n", "an empty field name");
    corrupt("Status: install ok installed\nVersion: 1\n", "a stanza without Package");
    corrupt("Package: \nStatus: install ok installed\n", "an empty Package");
    corrupt(ok + "Status: install ok installed\n", "a duplicate Status");
    corrupt(ok + "Package: b\n", "a duplicate Package");
    corrupt("Package: a\nStatus: install installed\n", "a two-word Status");
    corrupt("Package: a\nStatus: install ok installed extra\n", "a four-word Status");
    corrupt("Package: a\nStatus: install  ok installed\n", "a double space in Status");
    corrupt("Package: a\nStatus: install\tok installed\n", "a tab inside Status");
    corrupt("Package: a\nVersion: 1\n", "a stanza without Status");
    corrupt(" continuation first\nPackage: a\nStatus: install ok installed\n",
            "a continuation before any field");
    // A good stanza before a bad one does not survive: the whole answer is refused.
    corrupt(ok + "\nVersion: 1\n", "a second stanza without Package");
}

TEST_CASE("dpkg status: row cap, expired clock and empty input", "[dpkg][pkgdb]") {
    const std::string two = "Package: a\nStatus: install ok installed\n\nPackage: b\nStatus: install ok installed\n";
    {
        PkgDbBudget b = generous();
        b.rows_left = 1;
        const auto r = parse_dpkg_status(two, b);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == PkgDbCause::row_cap);
    }
    {
        // Exactly the cap is admitted; the next stanza is refused.
        PkgDbBudget b = generous();
        b.rows_left = 2;
        CHECK(parse_dpkg_status(two, b).has_value());
    }
    {
        // A skipped (not-installed) stanza costs a row too.
        PkgDbBudget b = generous();
        b.rows_left = 1;
        const auto r = parse_dpkg_status("Package: a\nStatus: purge ok not-installed\n\n" + two, b);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == PkgDbCause::row_cap);
    }
    {
        // The clock is read every 256 stanzas: a long text with an expired budget returns timeout.
        std::string many;
        for (int i = 0; i < 300; ++i)
            many += "Package: p" + std::to_string(i) + "\nStatus: install ok installed\n\n";
        PkgDbBudget b = generous();
        b.expired = [] { return true; };
        const auto r = parse_dpkg_status(many, b);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == PkgDbCause::timeout);
    }
    {
        PkgDbBudget b = generous();
        const auto r = parse_dpkg_status("", b);
        REQUIRE(r.has_value());
        CHECK(r->empty());
        const auto blank = parse_dpkg_status("\n\n\n", b);
        REQUIRE(blank.has_value());
        CHECK(blank->empty());
    }
}

TEST_CASE("dpkg has_duplicate_package: one (name, architecture) twice, a multi-arch sibling is not", "[dpkg][pkgdb]") {
    const DpkgPackage a{"libc6", "2.36", "amd64", "M", "install", "ok", "installed"};
    const DpkgPackage b{"libc6", "2.36", "i386", "M", "install", "ok", "installed"};
    const DpkgPackage c{"bash", "5.2", "amd64", "M", "install", "ok", "installed"};
    CHECK_FALSE(has_duplicate_package({}));
    CHECK_FALSE(has_duplicate_package({a, b, c}));
    DpkgPackage a2 = a;
    a2.version = "9.9"; // another version of the same package and architecture is still a duplicate
    CHECK(has_duplicate_package({a, c, a2}));
}

TEST_CASE("dpkg status.d merge: the status entry wins; a multi-arch sibling is not a duplicate",
          "[dpkg][pkgdb]") {
    std::vector<DpkgPackage> status{{"libc6", "2.36", "amd64", "M", "install", "ok", "installed"},
                                    {"bash", "5.2", "amd64", "M", "install", "ok", "installed"}};
    std::vector<DpkgPackage> status_d{{"bash", "9.9", "amd64", "Other", "install", "ok", "installed"},
                                      {"libc6", "2.36", "i386", "M", "install", "ok", "installed"},
                                      {"only-here", "1", "all", "M", "install", "ok", "installed"},
                                      {"only-here", "2", "all", "M", "install", "ok", "installed"}};
    merge_dpkg_status_d(status, std::move(status_d));
    REQUIRE(status.size() == 4);
    CHECK(status[1].name == "bash");
    CHECK(status[1].version == "5.2"); // the status entry, not the status.d one
    CHECK(status[2].architecture == "i386");
    CHECK(status[3].name == "only-here");
    CHECK(status[3].version == "1"); // first occurrence within status.d
}
