/**
 * test_pkgdb_changes.cpp -- read_package_changes (agents/core/include/yuzu/agent/pkgdb_read.hpp): the
 * installed packages of a scratch root with the time each last changed.
 *
 * What this pins:
 *   - rpm: for each committed capture the packages, their [epoch:]version-release and rpm's own install
 *     time (fedora41's list.txt and inventory.tsv are the oracle: the old path's own output).
 *   - the read is all or nothing: a failure of read_host_packages passes through verbatim with no
 *     packages, and a clock that lapses after the host read is pkgdb:timeout with none.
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

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <string_view>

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
};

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

const pkgdb::PackageChange* find(const pkgdb::PackageChanges& got, std::string_view name) {
    for (const auto& p : got.packages)
        if (p.name == name)
            return &p;
    return nullptr;
}

} // namespace

TEST_CASE("package changes, rpm: name, [epoch:]version-release, arch and install time of a capture",
          "[pkgdb][changes]") {
    Root root;
    install(root, kRpm[0]);
    const auto got = pkgdb::read_package_changes(root.str(), pkgdb::Limits{}, {});
    REQUIRE(got.failure.empty());
    CHECK(got.ecosystem == Eco::rpm);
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
        CHECK(got.ecosystem == Eco::rpm);
        CHECK(got.packages.size() == line_count(fixture(c.name, "inventory.tsv")));
        for (const auto& p : got.packages)
            CHECK(p.changed_at.has_value());
    }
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
    CHECK(got.ecosystem == Eco::none);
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

#endif // !_WIN32
