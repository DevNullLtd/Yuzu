/**
 * test_pkgdb_changes.cpp -- read_package_changes (agents/core/include/yuzu/agent/pkgdb_read.hpp): the
 * installed packages of a scratch root with the time each last changed.
 *
 * What this pins:
 *   - dpkg: each installed package of the real debian12 status file carries the mtime of its info list
 *     (set with utimensat, so it differs from the file's ctime), the multiarch `<package>:<arch>.list`
 *     leaf, a missing list giving no date and keeping the row, a symlinked list not followed, and an
 *     info directory that cannot be opened failing the read with its token.
 *   - rpm: for each committed capture the packages, their [epoch:]version-release and rpm's own install
 *     time (fedora41's list.txt and inventory.tsv are the oracle: the old path's own output).
 *   - the read is all or nothing: a failure of either database passes through verbatim with no
 *     packages, and a clock that lapses after the dpkg and rpm detection is pkgdb:timeout with none.
 *   - dpkg bracket: a status file rewritten, a journal record written, or a status.d directory created
 *     between the status read and the last list file refuses the read with its token and no packages
 *     (the test acts on the first clock poll after the host read, so nothing waits or races), and so
 *     does a status file written while the rpm database is read on a host with no dpkg package.
 *
 * Fixtures: the rpm databases are the real captures of tests/unit/fixtures/software-estate/pkgdb, copied
 * into a yuzu_test_ scratch root first. No test spawns a process, sleeps or touches the network.
 *
 * POSIX only: the reader compiles out on Windows, where this file is a no-op translation unit.
 */

#ifndef _WIN32

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/pkgdb_read.hpp>

#include "test_helpers.hpp"

#include <fcntl.h>
#include <sys/stat.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <map>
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

std::size_t line_count(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    REQUIRE(f.is_open());
    std::size_t n = 0;
    for (std::string line; std::getline(f, line);)
        n += !line.empty();
    return n;
}

struct Root {
    yuzu::test::TempDir dir{"yuzu_test_pkgdb_changes_"};
    Root() { fs::create_directories(dir.path); }
    [[nodiscard]] fs::path at(std::string_view rel) const { return dir.path / std::string{rel}; }
    [[nodiscard]] std::string str() const { return dir.path.string(); }
    void put(std::string_view rel, const fs::path& src) const {
        fs::create_directories(at(rel).parent_path());
        fs::copy_file(src, at(rel), fs::copy_options::overwrite_existing);
    }
    void put_text(std::string_view rel, const std::string& text) const {
        fs::create_directories(at(rel).parent_path());
        std::ofstream(at(rel), std::ios::binary) << text;
    }
};

/// Sets only the modification time, so the file's ctime stays the moment of this call.
void set_mtime(const fs::path& p, std::int64_t unix_s) {
    const timespec times[2] = {{.tv_sec = 1, .tv_nsec = 0}, {.tv_sec = unix_s, .tv_nsec = 0}};
    REQUIRE(::utimensat(AT_FDCWD, p.c_str(), times, 0) == 0);
}

// The installed packages of the debian12 status file: name, architecture, Multi-Arch: same.
struct DebPackage {
    const char* name;
    const char* arch;
    bool multi_arch_same;
};
constexpr DebPackage kDeb[] = {
    {"debconf", "all", false},   {"hostname", "arm64", false}, {"libacl1", "arm64", true},
    {"libattr1", "arm64", true}, {"libaudit-common", "all", false}, {"libgmp10", "arm64", true},
    {"libtinfo6", "arm64", true}, {"login", "arm64", false},    {"sed", "arm64", false},
    {"tzdata", "all", false},
};
constexpr std::int64_t kBase = 1'700'000'000;

std::string leaf_of(const DebPackage& p, bool multiarch) {
    return std::string{p.name} + (multiarch && p.multi_arch_same ? std::string{":"} + p.arch : "") + ".list";
}

/// Fills `root` as a debian12 root whose every package has a list file with mtime kBase + 3600 * index.
void fill_deb_root(const Root& root, bool multiarch) {
    root.put("var/lib/dpkg/status", fixture("debian12", "status"));
    if (multiarch)
        root.put_text("var/lib/dpkg/info/format", "1\n");
    for (std::size_t i = 0; i < std::size(kDeb); ++i) {
        const auto rel = "var/lib/dpkg/info/" + leaf_of(kDeb[i], multiarch);
        root.put_text(rel, "/.\n");
        set_mtime(root.at(rel), kBase + 3600 * static_cast<std::int64_t>(i));
    }
}

struct RpmCapture {
    const char* name;
    const char* file;
    const char* rel_dir; // where the database sits in a scratch root
};
constexpr RpmCapture kRpm[] = {
    {"fedora41", "rpmdb.sqlite", "var/lib/rpm"},        {"alma9", "rpmdb.sqlite", "var/lib/rpm"},
    {"leap156", "Packages.db", "usr/lib/sysimage/rpm"}, {"tumbleweed", "Packages.db", "usr/lib/sysimage/rpm"},
    {"alma8", "Packages", "var/lib/rpm"},               {"alma8-s390x", "Packages", "var/lib/rpm"},
};

void install(const Root& root, const RpmCapture& c) {
    root.put(std::string{c.rel_dir} + "/" + c.file, fixture(c.name, c.file));
}

/// Reads `root` and runs `act` on the first clock poll after read_host_packages' own polls, that is,
/// between the status read and the list files; the clock never lapses.
pkgdb::PackageChanges read_acting_after_host_read(const Root& root, const std::function<void()>& act) {
    std::size_t host_polls = 0;
    const auto counted = pkgdb::read_host_packages(root.str(), pkgdb::Limits{}, [&host_polls] {
        ++host_polls;
        return false;
    });
    REQUIRE(counted.failure.empty());
    std::size_t seen = 0;
    return pkgdb::read_package_changes(root.str(), pkgdb::Limits{}, [&seen, host_polls, &act] {
        if (++seen == host_polls + 1)
            act();
        return false;
    });
}

const pkgdb::PackageChange* find(const pkgdb::PackageChanges& got, std::string_view name) {
    for (const auto& p : got.packages)
        if (p.name == name)
            return &p;
    return nullptr;
}

/// A database was found, packages were listed, and every one is from `eco`.
bool all_from(const pkgdb::PackageChanges& got, Eco eco) {
    return got.database_found && !got.packages.empty() &&
           std::ranges::all_of(got.packages, [eco](const auto& p) { return p.ecosystem == eco; });
}

} // namespace

TEST_CASE("package changes, rpm: name, [epoch:]version-release, arch and install time of a capture",
          "[pkgdb][changes]") {
    Root root;
    install(root, kRpm[0]);
    const auto got = pkgdb::read_package_changes(root.str(), pkgdb::Limits{}, {});
    REQUIRE(got.failure.empty());
    CHECK(all_from(got, Eco::rpm));
    REQUIRE(got.packages.size() == 4);
    // list.txt of the capture: Sun Nov 30 2025 07:47:31 UTC is 1764488851.
    const auto* ssh = find(got, "libssh-config");
    REQUIRE(ssh != nullptr);
    CHECK(ssh->version == "0.11.3-1.fc41");
    CHECK(ssh->arch == "noarch");
    CHECK(ssh->changed_at == 1764488851);
    const auto* gmp = find(got, "gmp");
    REQUIRE(gmp != nullptr);
    CHECK(gmp->version == "1:6.3.0-2.fc41"); // inventory.tsv: epoch 1
    CHECK(gmp->arch == "aarch64");
    CHECK(gmp->changed_at == 1764488852);
}

TEST_CASE("package changes, rpm: every capture lists one package per database row, each with a time",
          "[pkgdb][changes]") {
    for (const auto& c : kRpm) {
        INFO(c.name);
        Root root;
        install(root, c);
        const auto got = pkgdb::read_package_changes(root.str(), pkgdb::Limits{}, {});
        REQUIRE(got.failure.empty());
        CHECK(all_from(got, Eco::rpm));
        CHECK(got.packages.size() == line_count(fixture(c.name, "inventory.tsv")));
        for (const auto& p : got.packages)
            CHECK(p.changed_at.has_value());
    }
}

TEST_CASE("package changes: a host holding packages in both databases lists both", "[pkgdb][changes]") {
    Root root;
    fill_deb_root(root, false);
    install(root, kRpm[0]);
    const auto got = pkgdb::read_package_changes(root.str(), pkgdb::Limits{}, {});
    REQUIRE(got.failure.empty());
    CHECK(got.degraded.empty());
    CHECK(got.database_found);
    REQUIRE(got.packages.size() == std::size(kDeb) + 4);
    CHECK(find(got, "sed")->ecosystem == Eco::dpkg);
    CHECK(find(got, "gmp")->ecosystem == Eco::rpm);
}

TEST_CASE("package changes: an empty dpkg database is found, and the rpm database beside it is read",
          "[pkgdb][changes]") {
    Root root;
    root.put_text("var/lib/dpkg/status", "");
    const auto empty = pkgdb::read_package_changes(root.str(), pkgdb::Limits{}, {});
    REQUIRE(empty.failure.empty());
    CHECK(empty.database_found);
    CHECK(empty.packages.empty());
    install(root, kRpm[0]);
    const auto got = pkgdb::read_package_changes(root.str(), pkgdb::Limits{}, {});
    REQUIRE(got.failure.empty());
    CHECK(got.packages.size() == 4);
    CHECK(all_from(got, Eco::rpm));
}

TEST_CASE("package changes: a status.d directory with no entry is a dpkg database", "[pkgdb][changes]") {
    Root root;
    fs::create_directories(root.at("var/lib/dpkg/status.d"));
    const auto got = pkgdb::read_package_changes(root.str(), pkgdb::Limits{}, {});
    REQUIRE(got.failure.empty());
    CHECK(got.database_found);
    CHECK(got.packages.empty());
}

TEST_CASE("package changes: an unreadable rpm database beside dpkg fails the whole read",
          "[pkgdb][changes]") {
    Root root;
    fill_deb_root(root, false);
    root.put_text("var/lib/rpm/rpmdb.sqlite", "not a database");
    const auto got = pkgdb::read_package_changes(root.str(), pkgdb::Limits{}, {});
    CHECK(got.failure.starts_with("rpm_sqlite:"));
    CHECK(got.packages.empty());
}

TEST_CASE("package changes: a status.d tree with no status file lists its packages", "[pkgdb][changes]") {
    Root root;
    root.put_text("var/lib/dpkg/status.d/base",
                  "Package: base\nStatus: install ok installed\nArchitecture: all\nVersion: 1.0\n\n");
    const auto got = pkgdb::read_package_changes(root.str(), pkgdb::Limits{}, {});
    REQUIRE(got.failure.empty());
    CHECK(got.database_found);
    CHECK(got.degraded == "dpkg_list:unreadable"); // no info directory: the row is undated
    REQUIRE(got.packages.size() == 1);
    CHECK(got.packages[0].name == "base");
}

TEST_CASE("package changes: read_host_packages failures pass through verbatim with no packages",
          "[pkgdb][changes]") {
    Root root;
    fs::create_directories(root.at("var/lib/dpkg/status")); // a directory where the roster belongs
    const auto host = pkgdb::read_host_packages(root.str(), pkgdb::Limits{}, {});
    REQUIRE_FALSE(host.failure.empty());
    const auto got = pkgdb::read_package_changes(root.str(), pkgdb::Limits{}, {});
    CHECK(got.failure == host.failure);
    CHECK(got.packages.empty());
    CHECK_FALSE(got.database_found);
}

TEST_CASE("package changes: a clock that lapses after the host read is pkgdb:timeout with no packages",
          "[pkgdb][changes]") {
    Root root;
    install(root, kRpm[0]);
    // Count how often the host read polls, then lapse on the poll after it.
    std::size_t polls = 0;
    const auto counted = pkgdb::read_host_packages(root.str(), pkgdb::Limits{}, [&polls] {
        ++polls;
        return false;
    });
    REQUIRE(counted.failure.empty());
    std::size_t seen = 0;
    const auto got = pkgdb::read_package_changes(root.str(), pkgdb::Limits{},
                                                 [&seen, polls] { return ++seen > polls; });
    CHECK(got.failure == "pkgdb:timeout");
    CHECK(got.packages.empty());
}

TEST_CASE("package changes, dpkg: each installed package carries the mtime of its list file",
          "[pkgdb][changes]") {
    const Root root;
    fill_deb_root(root, false);
    const auto got = pkgdb::read_package_changes(root.str(), pkgdb::Limits{}, {});
    REQUIRE(got.failure.empty());
    CHECK(all_from(got, Eco::dpkg));
    REQUIRE(got.packages.size() == std::size(kDeb));
    for (std::size_t i = 0; i < std::size(kDeb); ++i) {
        INFO(kDeb[i].name);
        const auto* p = find(got, kDeb[i].name);
        REQUIRE(p != nullptr);
        CHECK(p->arch == kDeb[i].arch);
        CHECK(p->changed_at == kBase + 3600 * static_cast<std::int64_t>(i));
    }
    CHECK(find(got, "sed")->version == "4.9-1+deb12u1"); // the Version field of the stanza
}

TEST_CASE("package changes, dpkg: a missing list file gives no date and keeps the row", "[pkgdb][changes]") {
    const Root root;
    fill_deb_root(root, false);
    fs::remove(root.at("var/lib/dpkg/info/sed.list"));
    const auto got = pkgdb::read_package_changes(root.str(), pkgdb::Limits{}, {});
    REQUIRE(got.failure.empty());
    REQUIRE(got.packages.size() == std::size(kDeb));
    CHECK_FALSE(find(got, "sed")->changed_at.has_value());
    CHECK(find(got, "login")->changed_at.has_value());
}

TEST_CASE("package changes, dpkg: a multiarch info database names a Multi-Arch: same list <package>:<arch>.list",
          "[pkgdb][changes]") {
    const Root root;
    fill_deb_root(root, true);
    // A bare list of the same package is not the one dpkg would read: it must not date it.
    root.put_text("var/lib/dpkg/info/libacl1.list", "/.\n");
    set_mtime(root.at("var/lib/dpkg/info/libacl1.list"), kBase - 99999);
    const auto got = pkgdb::read_package_changes(root.str(), pkgdb::Limits{}, {});
    REQUIRE(got.failure.empty());
    for (std::size_t i = 0; i < std::size(kDeb); ++i) {
        INFO(kDeb[i].name);
        CHECK(find(got, kDeb[i].name)->changed_at == kBase + 3600 * static_cast<std::int64_t>(i));
    }
}

TEST_CASE("package changes, dpkg: a symlinked list file is not followed and gives no date",
          "[pkgdb][changes]") {
    const Root root;
    fill_deb_root(root, false);
    const auto target = root.at("elsewhere.list");
    root.put_text("elsewhere.list", "/.\n");
    set_mtime(target, kBase + 5);
    fs::remove(root.at("var/lib/dpkg/info/login.list"));
    fs::create_symlink(target, root.at("var/lib/dpkg/info/login.list"));
    const auto got = pkgdb::read_package_changes(root.str(), pkgdb::Limits{}, {});
    REQUIRE(got.failure.empty());
    REQUIRE(got.packages.size() == std::size(kDeb));
    CHECK_FALSE(find(got, "login")->changed_at.has_value());
}

TEST_CASE("package changes, dpkg: an absent info directory keeps every row, undated and named",
          "[pkgdb][changes]") {
    Root absent;
    absent.put("var/lib/dpkg/status", fixture("debian12", "status"));
    const auto none = pkgdb::read_package_changes(absent.str(), pkgdb::Limits{}, {});
    CHECK(none.failure.empty());
    CHECK(none.degraded == "dpkg_list:unreadable");
    REQUIRE(none.packages.size() == std::size(kDeb));
    CHECK(std::ranges::none_of(none.packages, [](const auto& p) { return p.changed_at.has_value(); }));
}

TEST_CASE("package changes, dpkg: an installed stanza with no Version is kept and named corrupt",
          "[pkgdb][changes]") {
    const Root root;
    root.put_text("var/lib/dpkg/status",
                  "Package: bare\nStatus: install ok installed\nArchitecture: all\n\n");
    const auto got = pkgdb::read_package_changes(root.str(), pkgdb::Limits{}, {});
    CHECK(got.failure.empty());
    CHECK(got.degraded == "dpkg_list:unreadable,dpkg_status:corrupt");
    REQUIRE(got.packages.size() == 1);
    CHECK(got.packages[0].name == "bare");
    CHECK(got.packages[0].version.empty());
}

TEST_CASE("package changes, dpkg: an info directory that cannot be opened fails the read with its token",
          "[pkgdb][changes]") {
    Root file;
    file.put("var/lib/dpkg/status", fixture("debian12", "status"));
    file.put_text("var/lib/dpkg/info", "not a directory");
    const auto bad = pkgdb::read_package_changes(file.str(), pkgdb::Limits{}, {});
    CHECK(bad.failure == "dpkg_list:not_regular");
    CHECK(bad.packages.empty());
}

TEST_CASE("package changes, dpkg: a status file rewritten after the host read is refused",
          "[pkgdb][changes]") {
    const Root root;
    fill_deb_root(root, false);
    const auto got = read_acting_after_host_read(root, [&root] {
        std::ofstream(root.at("var/lib/dpkg/status"), std::ios::binary | std::ios::app) << "\n";
    });
    CHECK(got.failure == "dpkg_status:changed_during_read");
    CHECK(got.packages.empty());
}

TEST_CASE("package changes, dpkg: a journal record written after the host read is dpkg_updates:locked",
          "[pkgdb][changes]") {
    const Root root;
    fill_deb_root(root, false);
    const auto got = read_acting_after_host_read(
        root, [&root] { root.put_text("var/lib/dpkg/updates/0001", ""); });
    CHECK(got.failure == "dpkg_updates:locked");
    CHECK(got.packages.empty());
}

TEST_CASE("package changes: a dpkg install committing while rpm is read is refused, with no dpkg "
          "package installed before it",
          "[pkgdb][changes]") {
    const Root root;
    root.put_text("var/lib/dpkg/status", "");
    install(root, kRpm[0]);
    // The last clock poll of the host read is inside the rpm read, after the status read.
    std::size_t host_polls = 0;
    const auto counted = pkgdb::read_host_packages(root.str(), pkgdb::Limits{}, [&host_polls] {
        ++host_polls;
        return false;
    });
    REQUIRE(counted.failure.empty());
    REQUIRE(counted.ecosystem == Eco::rpm);
    std::size_t seen = 0;
    const auto got =
        pkgdb::read_package_changes(root.str(), pkgdb::Limits{}, [&seen, host_polls, &root] {
            if (++seen == host_polls)
                root.put_text(
                    "var/lib/dpkg/status",
                    "Package: late\nStatus: install ok installed\nArchitecture: all\nVersion: 1\n\n");
            return false;
        });
    CHECK(got.failure == "dpkg_status:changed_during_read");
    CHECK(got.packages.empty());
    CHECK_FALSE(got.database_found);
}

TEST_CASE("package changes, dpkg: a status.d directory created after the host read is refused",
          "[pkgdb][changes]") {
    const Root root;
    fill_deb_root(root, false);
    const auto got = read_acting_after_host_read(
        root, [&root] { fs::create_directories(root.at("var/lib/dpkg/status.d")); });
    CHECK(got.failure == "dpkg_status_d:changed_during_read");
    CHECK(got.packages.empty());
}

#endif // !_WIN32
