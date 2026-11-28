/**
 * test_pkgdb_file_list.cpp -- read_package_files (agents/core/include/yuzu/agent/pkgdb_read.hpp):
 * the installed instances of one package name with their file lists, over scratch filesystem roots.
 *
 * What this pins:
 *   - rpm: for each committed capture (sqlite, ndb, Berkeley DB) the list equals files.tsv, the
 *     per-package file lines beside the capture; one name in two versions (each with its own list),
 *     an unknown name, the instance cap, and a name with a '/' (nothing is opened).
 *   - dpkg: the list read from var/lib/dpkg/info, the arch-qualified leaf winning, the refusals (no
 *     list, a symlinked list, a list over its cap) and the before-and-after consistency check: a
 *     journal record or a replaced status file that appears AFTER the status read and BEFORE the
 *     answer is a named failure, never a list beside stale status metadata. The check is driven by
 *     the injected list reader, which acts between the two checks.
 *   - read_host_packages answers, by the shared rpm container loop, are unchanged for every capture.
 *
 * Fixtures: the rpm databases are the real captures of tests/unit/fixtures/software-estate/pkgdb
 * (provenance.txt has the commands); the dpkg status file is the real debian12 one, and so is each
 * capture's libacl1 .list (stored as lists/libacl1_arm64.list, since NTFS cannot hold the ':' of the
 * on-host name, and copied to var/lib/dpkg/info/libacl1:arm64.list in the scratch root). Every other
 * dpkg .list and the second dpkg architecture are hand-built or edited in a yuzu_test_ scratch root
 * and say so. No test spawns a process, sleeps or touches the network; sqlite fixtures are copied
 * into the scratch root first so no sidecar is created in the source tree.
 *
 * POSIX only: the reader compiles out on Windows, where this file is a no-op translation unit.
 */

#ifndef _WIN32

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/pkgdb_read.hpp>

#include "test_helpers.hpp"

#include <sqlite3.h>

#include <algorithm>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace fs = std::filesystem;
namespace pkgdb = yuzu::agent::pkgdb;
using Eco = pkgdb::HostPackages::Ecosystem;

namespace {

fs::path fixture(std::string_view capture, std::string_view file) {
    return fs::path{YUZU_TEST_FIXTURE_DIR} / "software-estate" / "pkgdb" / capture / file;
}

std::string read_text(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    REQUIRE(f.is_open());
    return std::string(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
}

struct Root {
    yuzu::test::TempDir dir{"yuzu_test_pkgdb_files_"};
    Root() { fs::create_directories(dir.path); }
    [[nodiscard]] fs::path at(std::string_view rel) const { return dir.path / std::string{rel}; }
    [[nodiscard]] std::string str() const { return dir.path.string(); }
    fs::path put(std::string_view rel, const fs::path& src) const {
        fs::create_directories(at(rel).parent_path());
        fs::copy_file(src, at(rel), fs::copy_options::overwrite_existing);
        return at(rel);
    }
    fs::path put_text(std::string_view rel, const std::string& text) const {
        fs::create_directories(at(rel).parent_path());
        std::ofstream f(at(rel), std::ios::binary);
        f << text;
        return at(rel);
    }
};

// ── rpm ─────────────────────────────────────────────────────────────────────

struct RpmCapture {
    const char* name;
    const char* file;
    const char* rel_dir; // where the database sits in a scratch root
};
constexpr RpmCapture kRpm[] = {
    {"fedora41", "rpmdb.sqlite", "var/lib/rpm"},   {"alma9", "rpmdb.sqlite", "var/lib/rpm"},
    {"leap156", "Packages.db", "usr/lib/sysimage/rpm"}, {"tumbleweed", "Packages.db", "usr/lib/sysimage/rpm"},
    {"alma8", "Packages", "var/lib/rpm"},          {"alma8-s390x", "Packages", "var/lib/rpm"},
};

void install(const Root& root, const RpmCapture& c) {
    root.put(std::string{c.rel_dir} + "/" + c.file, fixture(c.name, c.file));
}

std::map<std::string, std::vector<std::string>> oracle_files(std::string_view capture) {
    std::istringstream ss(read_text(fixture(capture, "files.tsv")));
    std::map<std::string, std::vector<std::string>> out;
    std::string line;
    while (std::getline(ss, line)) {
        const auto tab = line.find('\t');
        REQUIRE(tab != std::string::npos);
        out[line.substr(0, tab)].push_back(line.substr(tab + 1));
    }
    return out;
}

// The package names of a capture with how many rows carry each (several gpg-pubkey headers are
// installed side by side), from the old path's own output (inventory.tsv, column 1).
std::map<std::string, std::size_t> oracle_names(std::string_view capture) {
    std::istringstream ss(read_text(fixture(capture, "inventory.tsv")));
    std::map<std::string, std::size_t> out;
    std::string line;
    while (std::getline(ss, line))
        if (!line.empty())
            ++out[line.substr(0, line.find('\t'))];
    return out;
}

using SqliteDb = std::unique_ptr<sqlite3, int (*)(sqlite3*)>;

// EDITED copy of a real rpmdb.sqlite: every header row of a second real capture's database is added,
// so a package both captures hold is installed twice, in two different versions. The journal mode is
// switched first so the copy has no WAL sidecar.
void append_rows_of(const fs::path& db_path, const fs::path& other) {
    sqlite3* raw = nullptr;
    const int rc = sqlite3_open(db_path.string().c_str(), &raw);
    SqliteDb db{raw, &sqlite3_close};
    REQUIRE(rc == SQLITE_OK);
    const std::string sql = "PRAGMA journal_mode=DELETE; ATTACH DATABASE '" + other.string() +
                            "' AS other; INSERT INTO Packages(blob) SELECT blob FROM other.Packages";
    REQUIRE(sqlite3_exec(db.get(), sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK);
}

} // namespace

TEST_CASE("file list, rpm: every capture returns the oracle list for each named package",
          "[pkgdb][file_list]") {
    for (const auto& c : kRpm) {
        INFO(c.name);
        Root root;
        install(root, c);
        const auto oracle = oracle_files(c.name);
        const auto host = pkgdb::read_host_packages(root.str(), pkgdb::Limits{}, {});
        REQUIRE(host.failure.empty());
        REQUIRE(host.ecosystem == Eco::rpm);
        for (const auto& [name, rows] : oracle_names(c.name)) {
            INFO(name);
            const auto got = pkgdb::read_package_files(root.str(), name, pkgdb::Limits{}, {});
            REQUIRE(got.failure.empty());
            CHECK(got.ecosystem == Eco::rpm);
            REQUIRE(got.instances.size() == rows);
            const auto it = oracle.find(name);
            for (const auto& inst : got.instances) {
                if (it == oracle.end())
                    CHECK(inst.files.empty()); // gpg-pubkey owns no file
                else
                    CHECK(inst.files == it->second);
            }
            if (rows != 1)
                continue; // the version and arch of one named row are compared below only when unique
            // The version is the instance's [epoch:]version-release, as the host read names it.
            const auto p = std::find_if(host.rpm.begin(), host.rpm.end(),
                                        [&](const auto& r) { return r.name == name; });
            REQUIRE(p != host.rpm.end());
            const std::string want = (p->epoch ? std::to_string(*p->epoch) + ":" : std::string{}) +
                                     p->version + "-" + p->release;
            CHECK(got.instances[0].version == want);
            CHECK(got.instances[0].arch == p->arch);
        }
    }
}

TEST_CASE("file list, rpm: a name stored in two versions returns each with its own list (edited real database)",
          "[pkgdb][file_list]") {
    Root root;
    const auto db = root.put("var/lib/rpm/rpmdb.sqlite", fixture("fedora41", "rpmdb.sqlite"));
    // The second capture sits outside every rpm candidate directory: only the ATTACH reads it.
    append_rows_of(db, root.put("other/alma9.sqlite", fixture("alma9", "rpmdb.sqlite")));
    // gmp is in both captures (inventory.tsv): 1:6.3.0-2.fc41 with 15 files and 1:6.2.0-13.el9 with 17.
    const std::map<std::string, std::vector<std::string>> want{
        {"1:6.3.0-2.fc41", oracle_files("fedora41").at("gmp")},
        {"1:6.2.0-13.el9", oracle_files("alma9").at("gmp")}};

    const auto got = pkgdb::read_package_files(root.str(), "gmp", pkgdb::Limits{}, {});
    REQUIRE(got.failure.empty());
    CHECK(got.instances.size() == 2);
    std::map<std::string, std::vector<std::string>> have;
    for (const auto& inst : got.instances)
        have[inst.version] = inst.files;
    CHECK(have == want);

    pkgdb::Limits one;
    one.max_instances = 1;
    const auto capped = pkgdb::read_package_files(root.str(), "gmp", one, {});
    CHECK(capped.failure == "rpm_sqlite:row_cap");
    CHECK(capped.instances.empty());
}

TEST_CASE("file list, rpm: an unknown name returns no instances and no failure", "[pkgdb][file_list]") {
    Root root;
    install(root, kRpm[0]);
    const auto got = pkgdb::read_package_files(root.str(), "no-such-package", pkgdb::Limits{}, {});
    CHECK(got.failure.empty());
    CHECK(got.ecosystem == Eco::rpm);
    CHECK(got.instances.empty());
}

TEST_CASE("file list, rpm: a file list over max_files fails the whole read", "[pkgdb][file_list]") {
    Root root;
    install(root, kRpm[0]);
    const auto oracle = oracle_files("fedora41");
    const auto& [name, files] = *oracle.begin();
    pkgdb::Limits lim;
    lim.max_files = files.size() - 1;
    const auto got = pkgdb::read_package_files(root.str(), name, lim, {});
    CHECK(got.failure == "rpm_sqlite:row_cap");
    CHECK(got.instances.empty());
    CHECK(got.ecosystem == Eco::none);
}

TEST_CASE("file list: a name that is empty or holds '/' or NUL opens nothing", "[pkgdb][file_list]") {
    // The status file is damaged: any read of it would be a failure, so an empty failure proves none.
    Root root;
    root.put_text("var/lib/dpkg/status", "this is not a status file\n");
    for (const std::string& name : {std::string{}, std::string{"a/b"}, std::string{"../etc"},
                                    std::string{"a\0b", 3}}) {
        const auto got = pkgdb::read_package_files(root.str(), name, pkgdb::Limits{}, {});
        CHECK(got.failure.empty());
        CHECK(got.instances.empty());
    }
    // The same root with a valid name does read (and refuse) it: the guard above is what spared it.
    CHECK_FALSE(pkgdb::read_package_files(root.str(), "libacl1", pkgdb::Limits{}, {}).failure.empty());
}

TEST_CASE("file list: an expired clock is a timeout failure and no instances", "[pkgdb][file_list]") {
    Root rpm_root;
    install(rpm_root, kRpm[0]);
    const auto oracle = oracle_files("fedora41");
    const auto rpm = pkgdb::read_package_files(rpm_root.str(), oracle.begin()->first, pkgdb::Limits{},
                                               [] { return true; });
    CHECK(rpm.failure.ends_with(":timeout"));
    CHECK(rpm.instances.empty());

    Root dpkg_root;
    dpkg_root.put("var/lib/dpkg/status", fixture("debian12", "status"));
    dpkg_root.put_text("var/lib/dpkg/info/libacl1.list", "/.\n/lib\n");
    const auto dpkg = pkgdb::read_package_files(dpkg_root.str(), "libacl1", pkgdb::Limits{},
                                                [] { return true; });
    CHECK(dpkg.failure.ends_with(":timeout"));
    CHECK(dpkg.instances.empty());
}

TEST_CASE("file list: read_host_packages answers are unchanged by the shared rpm container loop",
          "[pkgdb][file_list]") {
    for (const auto& c : kRpm) {
        INFO(c.name);
        Root root;
        install(root, c);
        const auto host = pkgdb::read_host_packages(root.str(), pkgdb::Limits{}, {});
        REQUIRE(host.failure.empty());
        CHECK(host.ecosystem == Eco::rpm);
        std::set<std::string> names;
        for (const auto& p : host.rpm)
            names.insert(p.name);
        std::size_t rows = 0;
        std::set<std::string> want;
        for (const auto& [name, n] : oracle_names(c.name)) {
            rows += n;
            want.insert(name);
        }
        CHECK(host.rpm.size() == rows); // one package per old-path row
        CHECK(names == want);
    }
    Root empty;
    const auto none = pkgdb::read_host_packages(empty.str(), pkgdb::Limits{}, {});
    CHECK(none.failure.empty());
    CHECK(none.ecosystem == Eco::none);
}

// ── dpkg ────────────────────────────────────────────────────────────────────

namespace {

// libacl1 (arm64) and tzdata (all) are installed stanzas of the real debian12 status fixture.
constexpr std::string_view kAclList = "/.\n/lib\n/lib/aarch64-linux-gnu\n/lib/aarch64-linux-gnu/libacl.so.1\n";

void put_debian_status(const Root& root) {
    root.put("var/lib/dpkg/status", fixture("debian12", "status"));
}

// The stanza of `package` in a status text, without its trailing blank line.
std::string stanza_of(const std::string& status, std::string_view package) {
    const auto at = status.find("Package: " + std::string{package} + "\n");
    REQUIRE(at != std::string::npos);
    const auto end = status.find("\n\n", at);
    return status.substr(at, end == std::string::npos ? std::string::npos : end - at);
}

// EDITED real status: libacl1 is in the state `dpkg --remove` leaves, its configuration files kept.
std::string status_with_libacl1_removed() {
    std::string status = read_text(fixture("debian12", "status"));
    const std::string was = "Package: libacl1\nStatus: install ok installed";
    const auto at = status.find(was);
    REQUIRE(at != std::string::npos);
    status.replace(at, was.size(), "Package: libacl1\nStatus: deinstall ok config-files");
    return status;
}

} // namespace

TEST_CASE("file list, dpkg: an installed package returns its list from the info directory",
          "[pkgdb][file_list]") {
    Root root;
    put_debian_status(root);
    root.put_text("var/lib/dpkg/info/libacl1.list", std::string{kAclList});
    const auto got = pkgdb::read_package_files(root.str(), "libacl1", pkgdb::Limits{}, {});
    REQUIRE(got.failure.empty());
    CHECK(got.ecosystem == Eco::dpkg);
    REQUIRE(got.instances.size() == 1);
    CHECK(got.instances[0].arch == "arm64");
    CHECK(got.instances[0].files ==
          std::vector<std::string>{"/lib", "/lib/aarch64-linux-gnu", "/lib/aarch64-linux-gnu/libacl.so.1"});
    const auto host = pkgdb::read_host_packages(root.str(), pkgdb::Limits{}, {});
    const auto p = std::find_if(host.dpkg.begin(), host.dpkg.end(),
                                [](const auto& d) { return d.name == "libacl1"; });
    REQUIRE(p != host.dpkg.end());
    CHECK(got.instances[0].version == p->version);
}

TEST_CASE("file list, dpkg: the real libacl1 list of each capture is returned line for line",
          "[pkgdb][file_list]") {
    for (const char* capture : {"debian12", "ubuntu2404"}) {
        CAPTURE(capture);
        Root root;
        root.put("var/lib/dpkg/status", fixture(capture, "status"));
        // Stored without the ':' (NTFS cannot hold one); on a host the file is info/libacl1:arm64.list.
        root.put("var/lib/dpkg/info/libacl1:arm64.list", fixture(capture, "lists/libacl1_arm64.list"));
        std::vector<std::string> want;
        std::istringstream ss(read_text(fixture(capture, "lists/libacl1_arm64.list")));
        for (std::string line; std::getline(ss, line);)
            if (line != "/.")
                want.push_back(line);
        const auto got = pkgdb::read_package_files(root.str(), "libacl1", pkgdb::Limits{}, {});
        REQUIRE(got.failure.empty());
        REQUIRE(got.instances.size() == 1);
        CHECK(got.instances[0].files == want);
    }
}

TEST_CASE("file list, dpkg: the arch-qualified list file wins over the bare one", "[pkgdb][file_list]") {
    Root root;
    put_debian_status(root);
    root.put_text("var/lib/dpkg/info/libacl1:arm64.list", "/.\n/qualified\n");
    root.put_text("var/lib/dpkg/info/libacl1.list", "/.\n/bare\n");
    const auto got = pkgdb::read_package_files(root.str(), "libacl1", pkgdb::Limits{}, {});
    REQUIRE(got.failure.empty());
    REQUIRE(got.instances.size() == 1);
    CHECK(got.instances[0].files == std::vector<std::string>{"/qualified"});
}

TEST_CASE("file list, dpkg: two architectures return two instances and a ':arch' suffix picks one "
          "(edited real status)",
          "[pkgdb][file_list]") {
    Root root;
    std::string status = read_text(fixture("debian12", "status"));
    std::string amd64 = stanza_of(status, "libacl1");
    const auto arch = amd64.find("Architecture: arm64");
    REQUIRE(arch != std::string::npos);
    amd64.replace(arch, std::string_view{"Architecture: arm64"}.size(), "Architecture: amd64");
    root.put_text("var/lib/dpkg/status", status + "\n" + amd64 + "\n");
    root.put_text("var/lib/dpkg/info/libacl1:arm64.list", "/.\n/arm\n");
    root.put_text("var/lib/dpkg/info/libacl1:amd64.list", "/.\n/amd\n");

    const auto both = pkgdb::read_package_files(root.str(), "libacl1", pkgdb::Limits{}, {});
    REQUIRE(both.failure.empty());
    REQUIRE(both.instances.size() == 2);
    std::set<std::string> arches{both.instances[0].arch, both.instances[1].arch};
    CHECK(arches == std::set<std::string>{"arm64", "amd64"});

    const auto one = pkgdb::read_package_files(root.str(), "libacl1:amd64", pkgdb::Limits{}, {});
    REQUIRE(one.failure.empty());
    REQUIRE(one.instances.size() == 1);
    CHECK(one.instances[0].files == std::vector<std::string>{"/amd"});

    pkgdb::Limits lim;
    lim.max_instances = 1;
    CHECK(pkgdb::read_package_files(root.str(), "libacl1", lim, {}).failure == "dpkg_status:row_cap");
}

TEST_CASE("file list, dpkg: a package that is not installed returns no instances and no failure",
          "[pkgdb][file_list]") {
    Root root;
    put_debian_status(root);
    for (const char* name : {"no-such-package", "Bad_Name", "libacl1:ARM"}) {
        const auto got = pkgdb::read_package_files(root.str(), name, pkgdb::Limits{}, {});
        CHECK(got.failure.empty());
        CHECK(got.ecosystem == Eco::dpkg);
        CHECK(got.instances.empty());
    }

    // A stanza that names the package in another state is not an installed instance, even with its
    // list file still on disk (a broken state filter would return it).
    Root removed;
    removed.put_text("var/lib/dpkg/status", status_with_libacl1_removed());
    removed.put_text("var/lib/dpkg/info/libacl1:arm64.list", std::string{kAclList});
    const auto got = pkgdb::read_package_files(removed.str(), "libacl1", pkgdb::Limits{}, {});
    CHECK(got.failure.empty());
    CHECK(got.ecosystem == Eco::dpkg);
    CHECK(got.instances.empty());
}

TEST_CASE("file list, dpkg: an installed package with no list file fails dpkg_list:unreadable",
          "[pkgdb][file_list]") {
    Root root;
    put_debian_status(root);
    root.put_text("var/lib/dpkg/info/other.list", "/.\n");
    const auto got = pkgdb::read_package_files(root.str(), "libacl1", pkgdb::Limits{}, {});
    CHECK(got.failure == "dpkg_list:unreadable");
    CHECK(got.instances.empty());
    CHECK(got.ecosystem == Eco::none);

    Root no_info_dir;
    put_debian_status(no_info_dir);
    CHECK(pkgdb::read_package_files(no_info_dir.str(), "libacl1", pkgdb::Limits{}, {}).failure ==
          "dpkg_list:unreadable");
}

TEST_CASE("file list, dpkg: a list file that is a symlink is refused", "[pkgdb][file_list]") {
    Root root;
    put_debian_status(root);
    const auto target = root.put_text("elsewhere.list", "/.\n/stolen\n");
    fs::create_directories(root.at("var/lib/dpkg/info"));
    fs::create_symlink(target, root.at("var/lib/dpkg/info/libacl1.list"));
    const auto got = pkgdb::read_package_files(root.str(), "libacl1", pkgdb::Limits{}, {});
    CHECK(got.failure == "dpkg_list:symlink_refused");
    CHECK(got.instances.empty());
}

TEST_CASE("file list, dpkg: a list file above the byte cap fails with its cap cause", "[pkgdb][file_list]") {
    Root root;
    put_debian_status(root);
    std::string big = "/.\n";
    while (big.size() < 20000)
        big += "/usr/share/doc/libacl1/a-long-enough-file-name\n";
    root.put_text("var/lib/dpkg/info/libacl1.list", big);
    pkgdb::Limits lim;
    lim.dpkg_max_bytes = fs::file_size(root.at("var/lib/dpkg/status")) + 64; // the status still fits
    const auto got = pkgdb::read_package_files(root.str(), "libacl1", lim, {});
    CHECK(got.failure == "dpkg_list:oversized");
    CHECK(got.instances.empty());

    pkgdb::Limits few;
    few.max_files = 2;
    root.put_text("var/lib/dpkg/info/libacl1.list", "/.\n/a\n/b\n/c\n");
    CHECK(pkgdb::read_package_files(root.str(), "libacl1", few, {}).failure == "dpkg_list:row_cap");
}

TEST_CASE("file list, dpkg: a pending update journal answers dpkg_updates:locked", "[pkgdb][file_list]") {
    Root root;
    put_debian_status(root);
    root.put_text("var/lib/dpkg/info/libacl1.list", std::string{kAclList});
    root.put_text("var/lib/dpkg/updates/0001", "Package: libacl1\n");
    const auto got = pkgdb::read_package_files(root.str(), "libacl1", pkgdb::Limits{}, {});
    CHECK(got.failure == "dpkg_updates:locked");
    CHECK(got.instances.empty());
}

TEST_CASE("file list, dpkg: a journal record planted between the status read and the list reads is locked",
          "[pkgdb][file_list]") {
    Root root;
    put_debian_status(root);
    root.put_text("var/lib/dpkg/info/libacl1.list", std::string{kAclList});
    int calls = 0;
    const auto got = pkgdb::read_package_files(
        root.str(), "libacl1", pkgdb::Limits{}, {},
        [&](int dir_fd, const char* name, std::size_t cap) {
            ++calls;
            root.put_text("var/lib/dpkg/updates/0002", "Package: libacl1\n"); // dpkg starts an upgrade
            return yuzu::shared::read_file_no_follow_at(dir_fd, name, cap);
        });
    CHECK(calls == 2); // the injected reader acted (the arch-qualified leaf is absent, then the bare one)
    CHECK(got.failure == "dpkg_updates:locked");
    CHECK(got.instances.empty());
}

TEST_CASE("file list, dpkg: a status file replaced between the status read and the list reads is "
          "changed_during_read",
          "[pkgdb][file_list]") {
    Root root;
    put_debian_status(root);
    root.put_text("var/lib/dpkg/info/libacl1.list", std::string{kAclList});
    const auto got = pkgdb::read_package_files(
        root.str(), "libacl1", pkgdb::Limits{}, {},
        [&](int dir_fd, const char* name, std::size_t cap) {
            // dpkg rewrites the status file by rename: a new file takes the old one's name.
            const auto fresh = root.put_text("var/lib/dpkg/status.new", read_text(root.at("var/lib/dpkg/status")));
            fs::rename(fresh, root.at("var/lib/dpkg/status"));
            return yuzu::shared::read_file_no_follow_at(dir_fd, name, cap);
        });
    CHECK(got.failure == "dpkg_status:changed_during_read");
    CHECK(got.instances.empty());
    CHECK(got.ecosystem == Eco::none);
}

TEST_CASE("file list, dpkg: an untouched tree passes the closing check and returns its list",
          "[pkgdb][file_list]") {
    Root root;
    put_debian_status(root);
    root.put_text("var/lib/dpkg/info/libacl1.list", std::string{kAclList});
    int calls = 0;
    const auto got = pkgdb::read_package_files(
        root.str(), "libacl1", pkgdb::Limits{}, {}, [&](int dir_fd, const char* name, std::size_t cap) {
            ++calls;
            return yuzu::shared::read_file_no_follow_at(dir_fd, name, cap);
        });
    CHECK(calls == 2); // the arch-qualified leaf is absent, then the bare one is read
    CHECK(got.failure.empty());
    REQUIRE(got.instances.size() == 1);
    CHECK(got.instances[0].files.size() == 3);
}

TEST_CASE("file list: detection is read_host_packages's, dpkg only when a stanza is installed",
          "[pkgdb][file_list]") {
    // A stale dpkg tree (its only stanza is not installed) beside an rpm database: rpm answers.
    Root stale;
    install(stale, kRpm[0]);
    stale.put_text("var/lib/dpkg/status", stanza_of(status_with_libacl1_removed(), "libacl1") + "\n");
    const auto rpm = pkgdb::read_package_files(stale.str(), "gmp", pkgdb::Limits{}, {});
    CHECK(rpm.failure.empty());
    CHECK(rpm.ecosystem == Eco::rpm);
    CHECK(rpm.instances.size() == 1);

    // An installed stanza beside the same rpm database: dpkg answers, and gmp is not a dpkg package here.
    Root both;
    install(both, kRpm[0]);
    put_debian_status(both);
    const auto dpkg = pkgdb::read_package_files(both.str(), "gmp", pkgdb::Limits{}, {});
    CHECK(dpkg.failure.empty());
    CHECK(dpkg.ecosystem == Eco::dpkg);
    CHECK(dpkg.instances.empty());
}

#else // _WIN32

#include <catch2/catch_test_macros.hpp>

// The reader is POSIX only; nothing to test here.

#endif // !_WIN32
