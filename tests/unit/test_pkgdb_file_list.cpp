/**
 * test_pkgdb_file_list.cpp -- read_package_files (agents/core/include/yuzu/agent/pkgdb_read.hpp):
 * the instances of one package name with their file lists, over scratch filesystem roots.
 *
 * What this pins:
 *   - rpm: for each committed capture (sqlite, ndb, Berkeley DB) the list equals files.tsv, the
 *     per-package file lines beside the capture; one name in two versions (each with its own list),
 *     an unknown name, the instance cap, a header with no NAME or an empty one, and the kept-bytes bound.
 *   - dpkg: the list read from var/lib/dpkg/info as the ONE leaf dpkg itself opens (qualified only for a
 *     Multi-Arch: same package in a format-1 info database, bare otherwise, never a fallback), the info
 *     format refusals, a package in every state that has files on disk, names outside any grammar, the
 *     refusals (no list, a symlinked list or info directory, a list over its cap, lists that together
 *     exceed the budget) and the before-and-after consistency check over the status file and status.d:
 *     a journal record or a changed roster that appears AFTER the status read and BEFORE the answer is a
 *     named failure, never a list beside stale status metadata. The check is driven by the injected list
 *     reader, which acts between the two checks.
 *   - both databases: instances from each are returned, dpkg first; a failure in either returns nothing.
 *   - a name that is empty or holds '/' or NUL is only a miss.
 *   - read_host_packages answers, by the shared rpm container loop, are unchanged for every capture.
 *
 * Fixtures: the rpm databases are the real captures of tests/unit/fixtures/software-estate/pkgdb
 * (provenance.txt has the commands); the dpkg status file is the real debian12 one, and so are each
 * capture's libacl1 .list and its info `format` file (stored as lists/libacl1_arm64.list and
 * lists/format, since NTFS cannot hold the ':' of the on-host list name, and copied to
 * var/lib/dpkg/info/libacl1:arm64.list and info/format in the scratch root). Every other dpkg .list,
 * every other status stanza and the second dpkg architecture are hand-built or edited in a yuzu_test_
 * scratch root and say so, as do the two rpm headers without a usable NAME (hand-built, added to a copy
 * of a real database). No test spawns a process, sleeps or touches the network; sqlite fixtures are
 * copied into the scratch root first so no sidecar is created in the source tree.
 *
 * POSIX only: the reader compiles out on Windows, where this file is a no-op translation unit.
 */

#ifndef _WIN32

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/pkgdb_read.hpp>

#include "test_helpers.hpp"

#include <sqlite3.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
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
using SqliteStmt = std::unique_ptr<sqlite3_stmt, int (*)(sqlite3_stmt*)>;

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

// EDITED copy of a real rpmdb.sqlite: its own header rows, doubled `times` times.
void double_rows(const fs::path& db_path, int times) {
    sqlite3* raw = nullptr;
    const int rc = sqlite3_open(db_path.string().c_str(), &raw);
    SqliteDb db{raw, &sqlite3_close};
    REQUIRE(rc == SQLITE_OK);
    REQUIRE(sqlite3_exec(db.get(), "PRAGMA journal_mode=DELETE", nullptr, nullptr, nullptr) == SQLITE_OK);
    for (int i = 0; i < times; ++i)
        REQUIRE(sqlite3_exec(db.get(), "INSERT INTO Packages(blob) SELECT blob FROM Packages", nullptr,
                             nullptr, nullptr) == SQLITE_OK);
}

// HAND-BUILT rpm header blob (no magic) holding the given STRING tags in order: il, dl, the 16-byte index
// entries, then the data. The committed captures hold no header without a NAME.
std::vector<std::uint8_t> string_header(const std::vector<std::pair<std::uint32_t, std::string>>& tags) {
    std::vector<std::uint8_t> index, data, blob;
    const auto be32 = [](std::vector<std::uint8_t>& b, std::uint32_t v) {
        for (int shift = 24; shift >= 0; shift -= 8)
            b.push_back(static_cast<std::uint8_t>(v >> shift));
    };
    for (const auto& [tag, value] : tags) {
        be32(index, tag);
        be32(index, yuzu::shared::rpm_type::kString);
        be32(index, static_cast<std::uint32_t>(data.size()));
        be32(index, 1);
        data.insert(data.end(), value.begin(), value.end());
        data.push_back(0);
    }
    be32(blob, static_cast<std::uint32_t>(tags.size()));
    be32(blob, static_cast<std::uint32_t>(data.size()));
    blob.insert(blob.end(), index.begin(), index.end());
    blob.insert(blob.end(), data.begin(), data.end());
    return blob;
}

// EDITED copy of a real rpmdb.sqlite: one more header row, so the rest of the database is real.
void append_blob(const fs::path& db_path, const std::vector<std::uint8_t>& blob) {
    sqlite3* raw = nullptr;
    const int rc = sqlite3_open(db_path.string().c_str(), &raw);
    SqliteDb db{raw, &sqlite3_close};
    REQUIRE(rc == SQLITE_OK);
    REQUIRE(sqlite3_exec(db.get(), "PRAGMA journal_mode=DELETE", nullptr, nullptr, nullptr) == SQLITE_OK);
    sqlite3_stmt* raw_stmt = nullptr;
    REQUIRE(sqlite3_prepare_v2(db.get(), "INSERT INTO Packages(blob) VALUES (?)", -1, &raw_stmt, nullptr) ==
            SQLITE_OK);
    SqliteStmt stmt{raw_stmt, &sqlite3_finalize};
    REQUIRE(sqlite3_bind_blob(stmt.get(), 1, blob.data(), static_cast<int>(blob.size()), SQLITE_STATIC) ==
            SQLITE_OK);
    REQUIRE(sqlite3_step(stmt.get()) == SQLITE_DONE);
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
            CHECK(got.database_found);
            REQUIRE(got.instances.size() == rows);
            const auto it = oracle.find(name);
            for (const auto& inst : got.instances) {
                CHECK(inst.ecosystem == Eco::rpm);
                CHECK(inst.state == "installed");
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
    CHECK(got.database_found);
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
    CHECK_FALSE(got.database_found);
}

TEST_CASE("file list, rpm: a header with no NAME or an empty NAME fails the lookup of any name as corrupt "
          "(edited real database)",
          "[pkgdb][file_list]") {
    namespace rpm_tag = yuzu::shared::rpm_tag;
    // A header that names no package is a damaged record, never "some other package": the same refusal
    // read_host_packages makes of the same database.
    const std::vector<std::uint8_t> nameless = string_header({{rpm_tag::kVersion, "1.0"}});
    const std::vector<std::uint8_t> empty_name = string_header({{rpm_tag::kName, ""}});
    for (const auto* bad : {&nameless, &empty_name}) {
        Root root;
        append_blob(root.put("var/lib/rpm/rpmdb.sqlite", fixture("fedora41", "rpmdb.sqlite")), *bad);
        CHECK(pkgdb::read_host_packages(root.str(), pkgdb::Limits{}, {}).failure == "rpm_sqlite:corrupt");
        for (const char* name : {"gmp", "no-such-package"}) {
            INFO(name);
            const auto got = pkgdb::read_package_files(root.str(), name, pkgdb::Limits{}, {});
            CHECK(got.failure == "rpm_sqlite:corrupt");
            CHECK(got.instances.empty());
            CHECK_FALSE(got.database_found);
        }
    }
    Root control; // the same database without the extra row answers
    install(control, kRpm[0]);
    CHECK(pkgdb::read_package_files(control.str(), "gmp", pkgdb::Limits{}, {}).failure.empty());
}

TEST_CASE("file list: a name that is empty or holds '/' or NUL is a miss, never a refusal", "[pkgdb][file_list]") {
    // The name is only ever COMPARED with the databases' names; it forms no path, query or command. So
    // each of these answers what is true: the database was read and no package has that name.
    const std::vector<std::string> names{std::string{}, std::string{"a/b"}, std::string{"../etc"},
                                         std::string{"a\0b", 3}};
    Root dpkg_root;
    dpkg_root.put("var/lib/dpkg/status", fixture("debian12", "status"));
    Root rpm_root;
    install(rpm_root, kRpm[0]);
    for (const auto* root : {&dpkg_root, &rpm_root}) {
        for (const auto& name : names) {
            const auto got = pkgdb::read_package_files(root->str(), name, pkgdb::Limits{}, {});
            CHECK(got.failure.empty());
            CHECK(got.database_found);
            CHECK(got.instances.empty());
        }
    }
    // "No database" is answered only when there is none.
    Root empty;
    const auto none = pkgdb::read_package_files(empty.str(), "a/b", pkgdb::Limits{}, {});
    CHECK(none.failure.empty());
    CHECK_FALSE(none.database_found);
    CHECK(none.instances.empty());

    // The status file IS read for such a name, so a damaged one is a named failure, not "not installed".
    Root damaged;
    damaged.put_text("var/lib/dpkg/status", "this is not a status file\n");
    CHECK(pkgdb::read_package_files(damaged.str(), "a/b", pkgdb::Limits{}, {}).failure == "dpkg_status:corrupt");
}

TEST_CASE("file list: an expired clock is a timeout failure and no instances", "[pkgdb][file_list]") {
    Root rpm_root;
    install(rpm_root, kRpm[0]);
    const auto oracle = oracle_files("fedora41");
    const auto rpm = pkgdb::read_package_files(rpm_root.str(), oracle.begin()->first, pkgdb::Limits{},
                                               [] { return true; });
    CHECK(rpm.failure == "rpm_sqlite:timeout");
    CHECK(rpm.instances.empty());
    CHECK_FALSE(rpm.database_found);

    Root dpkg_root;
    dpkg_root.put("var/lib/dpkg/status", fixture("debian12", "status"));
    dpkg_root.put_text("var/lib/dpkg/info/libacl1.list", "/.\n/lib\n");
    const auto dpkg = pkgdb::read_package_files(dpkg_root.str(), "libacl1", pkgdb::Limits{},
                                                [] { return true; });
    CHECK(dpkg.failure == "dpkg_list:timeout");
    CHECK(dpkg.instances.empty());
    CHECK_FALSE(dpkg.database_found);

    // A status.d tree reaches the roster stamp's own listing first.
    Root status_d_root;
    status_d_root.put_text("var/lib/dpkg/status.d/pkg-a", "Package: pkg-a\nVersion: 1\nArchitecture: all\n");
    const auto stamped = pkgdb::read_package_files(status_d_root.str(), "pkg-a", pkgdb::Limits{},
                                                   [] { return true; });
    CHECK(stamped.failure == "dpkg_status_d:timeout");
    CHECK(stamped.instances.empty());
}

TEST_CASE("file list: the same over-size list is byte_cap at the same figure in both ecosystems",
          "[pkgdb][file_list]") {
    // The kept bound of a file-list read is ONE figure, Limits::file_list_max_kept_bytes, charged per path
    // as its length plus sizeof(std::string). gmp's real fedora41 list is written as a dpkg list too.
    const auto gmp = oracle_files("fedora41").at("gmp");
    std::uint64_t charge = 0;
    std::string list = "/.\n";
    for (const auto& path : gmp) {
        charge += sizeof(std::string) + path.size();
        list += path + "\n";
    }

    Root rpm_root;
    install(rpm_root, kRpm[0]);
    Root dpkg_root;
    dpkg_root.put_text("var/lib/dpkg/status", "Package: gmp\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1\n");
    dpkg_root.put_text("var/lib/dpkg/info/gmp.list", list);

    pkgdb::Limits lim;
    lim.file_list_max_kept_bytes = charge - 1;
    CHECK(pkgdb::read_package_files(rpm_root.str(), "gmp", lim, {}).failure == "rpm_sqlite:byte_cap");
    CHECK(pkgdb::read_package_files(dpkg_root.str(), "gmp", lim, {}).failure == "dpkg_list:byte_cap");

    // dpkg keeps only the paths; an rpm read also keeps the package's own strings, so it needs a little more.
    lim.file_list_max_kept_bytes = charge;
    const auto dpkg = pkgdb::read_package_files(dpkg_root.str(), "gmp", lim, {});
    REQUIRE(dpkg.failure.empty());
    REQUIRE(dpkg.instances.size() == 1);
    CHECK(dpkg.instances[0].files == gmp);
    lim.file_list_max_kept_bytes = charge + 4096;
    const auto rpm = pkgdb::read_package_files(rpm_root.str(), "gmp", lim, {});
    REQUIRE(rpm.failure.empty());
    REQUIRE(rpm.instances.size() == 1);
    CHECK(rpm.instances[0].files == gmp);

    // read_host_packages keeps its own 8 MiB bound, unaffected by the file-list figure.
    pkgdb::Limits tiny;
    tiny.file_list_max_kept_bytes = 1;
    CHECK(pkgdb::read_host_packages(rpm_root.str(), tiny, {}).failure.empty());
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

// libacl1 (arm64, Multi-Arch: same) and tzdata (all, Multi-Arch: foreign) are installed stanzas of the
// real debian12 status fixture.
constexpr std::string_view kAclList = "/.\n/lib\n/lib/aarch64-linux-gnu\n/lib/aarch64-linux-gnu/libacl.so.1\n";
const std::vector<std::string> kAclFiles{"/lib", "/lib/aarch64-linux-gnu", "/lib/aarch64-linux-gnu/libacl.so.1"};

void put_debian_status(const Root& root) {
    root.put("var/lib/dpkg/status", fixture("debian12", "status"));
}

// The info database's format file, as dpkg writes it ("1\n" is the multiarch layout).
void put_format(const Root& root, const std::string& text) {
    root.put_text("var/lib/dpkg/info/format", text);
}

// A real-shaped root: the real debian12 status, a format-1 info database, and libacl1's list under the
// arch-qualified name dpkg gives a Multi-Arch: same package there.
void put_multiarch_root(const Root& root, std::string_view acl_list = kAclList) {
    put_debian_status(root);
    put_format(root, "1\n");
    root.put_text("var/lib/dpkg/info/libacl1:arm64.list", std::string{acl_list});
}

// The stanza of `package` in a status text, without its trailing blank line.
std::string stanza_of(const std::string& status, std::string_view package) {
    const auto at = status.find("Package: " + std::string{package} + "\n");
    REQUIRE(at != std::string::npos);
    const auto end = status.find("\n\n", at);
    return status.substr(at, end == std::string::npos ? std::string::npos : end - at);
}

// HAND-BUILT status stanza (with its trailing blank line).
std::string make_stanza(std::string_view package, std::string_view arch,
                        std::string_view status = "install ok installed", std::string_view multi_arch = {}) {
    std::string out = "Package: " + std::string{package} + "\nStatus: " + std::string{status} +
                      "\nArchitecture: " + std::string{arch} + "\nVersion: 1.0-1\n";
    if (!multi_arch.empty())
        out += "Multi-Arch: " + std::string{multi_arch} + "\n";
    return out + "\n";
}

// EDITED real status: libacl1's Status line is replaced.
std::string status_with_libacl1(std::string_view status_line) {
    std::string status = read_text(fixture("debian12", "status"));
    const std::string was = "Package: libacl1\nStatus: install ok installed";
    const auto at = status.find(was);
    REQUIRE(at != std::string::npos);
    status.replace(at, was.size(), "Package: libacl1\nStatus: " + std::string{status_line});
    return status;
}

// EDITED real status: libacl1 is in the state `dpkg --remove` leaves, its configuration files kept.
std::string status_with_libacl1_removed() {
    return status_with_libacl1("deinstall ok config-files");
}

std::string size_filler(std::size_t at_least) {
    std::string out = "/.\n";
    while (out.size() < at_least)
        out += "/usr/share/doc/libacl1/a-long-enough-file-name\n";
    return out;
}

} // namespace

TEST_CASE("file list, dpkg: an installed package returns its list from the info directory",
          "[pkgdb][file_list]") {
    Root root;
    put_multiarch_root(root);
    const auto got = pkgdb::read_package_files(root.str(), "libacl1", pkgdb::Limits{}, {});
    REQUIRE(got.failure.empty());
    CHECK(got.database_found);
    REQUIRE(got.instances.size() == 1);
    CHECK(got.instances[0].ecosystem == Eco::dpkg);
    CHECK(got.instances[0].arch == "arm64");
    CHECK(got.instances[0].state == "installed");
    CHECK(got.instances[0].files == kAclFiles);
    const auto host = pkgdb::read_host_packages(root.str(), pkgdb::Limits{}, {});
    const auto p = std::find_if(host.dpkg.begin(), host.dpkg.end(),
                                [](const auto& d) { return d.name == "libacl1"; });
    REQUIRE(p != host.dpkg.end());
    CHECK(p->multi_arch_same);
    CHECK(got.instances[0].version == p->version);
}

TEST_CASE("file list, dpkg: the real libacl1 list and format of each capture are used line for line",
          "[pkgdb][file_list]") {
    for (const char* capture : {"debian12", "ubuntu2404"}) {
        CAPTURE(capture);
        Root root;
        root.put("var/lib/dpkg/status", fixture(capture, "status"));
        // The real info database of both images is format 1; the file is stored without the ':' (NTFS
        // cannot hold one), on a host it is info/libacl1:arm64.list.
        root.put("var/lib/dpkg/info/format", fixture(capture, "lists/format"));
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

TEST_CASE("file list, dpkg: one leaf is read, by Multi-Arch and the info format, and never a fallback",
          "[pkgdb][file_list]") {
    SECTION("a package that is not Multi-Arch: same reads its bare list; a stale qualified one is ignored") {
        Root root;
        put_debian_status(root);
        put_format(root, "1\n");
        root.put_text("var/lib/dpkg/info/tzdata:all.list", "/.\n/stale\n"); // tzdata is Multi-Arch: foreign
        root.put_text("var/lib/dpkg/info/tzdata.list", "/.\n/bare\n");
        const auto got = pkgdb::read_package_files(root.str(), "tzdata", pkgdb::Limits{}, {});
        REQUIRE(got.failure.empty());
        REQUIRE(got.instances.size() == 1);
        CHECK(got.instances[0].files == std::vector<std::string>{"/bare"});
    }
    SECTION("a Multi-Arch: same package in a format-1 database reads its qualified list") {
        Root root;
        put_multiarch_root(root);
        root.put_text("var/lib/dpkg/info/libacl1.list", "/.\n/bare\n"); // a leftover: never read
        const auto got = pkgdb::read_package_files(root.str(), "libacl1", pkgdb::Limits{}, {});
        REQUIRE(got.failure.empty());
        REQUIRE(got.instances.size() == 1);
        CHECK(got.instances[0].files == kAclFiles);
    }
    SECTION("a Multi-Arch: same package with only a bare list is unreadable, not read as the bare one") {
        Root root;
        put_debian_status(root);
        put_format(root, "1\n");
        root.put_text("var/lib/dpkg/info/libacl1.list", std::string{kAclList});
        const auto got = pkgdb::read_package_files(root.str(), "libacl1", pkgdb::Limits{}, {});
        CHECK(got.failure == "dpkg_list:unreadable");
        CHECK(got.instances.empty());
        CHECK_FALSE(got.database_found);
    }
    SECTION("the legacy layout (format 0 or no format file) uses the bare leaf for a Multi-Arch: same package") {
        for (const char* format : {"0\n", "0", ""}) {
            CAPTURE(format);
            Root root;
            put_debian_status(root);
            if (std::string_view{format}.size() != 0)
                put_format(root, format);
            root.put_text("var/lib/dpkg/info/libacl1:arm64.list", "/.\n/stale\n"); // never read here
            root.put_text("var/lib/dpkg/info/libacl1.list", std::string{kAclList});
            const auto got = pkgdb::read_package_files(root.str(), "libacl1", pkgdb::Limits{}, {});
            REQUIRE(got.failure.empty());
            REQUIRE(got.instances.size() == 1);
            CHECK(got.instances[0].files == kAclFiles);
        }
    }
}

TEST_CASE("file list, dpkg: an info format other than 0 or 1, a format-new beside it or an unreadable one is "
          "refused before any list is read",
          "[pkgdb][file_list]") {
    struct Case {
        const char* what;
        std::function<void(const Root&)> setup;
        const char* failure;
    };
    const std::vector<Case> cases{
        {"format 2", [](const Root& r) { put_format(r, "2\n"); }, "dpkg_list:unsupported_format"},
        {"format-new beside format 1",
         [](const Root& r) {
             put_format(r, "1\n");
             r.put_text("var/lib/dpkg/info/format-new", "2\n");
         },
         "dpkg_list:unsupported_format"},
        {"format-new and no format file",
         [](const Root& r) { r.put_text("var/lib/dpkg/info/format-new", "1\n"); },
         "dpkg_list:unsupported_format"},
        {"a format that is not a number", [](const Root& r) { put_format(r, "banana\n"); }, "dpkg_list:corrupt"},
        {"an empty format", [](const Root& r) { put_format(r, ""); }, "dpkg_list:corrupt"},
        {"an oversized format", [](const Root& r) { put_format(r, std::string(200, '1')); },
         "dpkg_list:oversized"},
        {"a format that is a directory",
         [](const Root& r) { fs::create_directories(r.at("var/lib/dpkg/info/format")); },
         "dpkg_list:not_regular"},
        {"a format that is a symlink",
         [](const Root& r) {
             const auto target = r.put_text("elsewhere", "1\n");
             fs::create_symlink(target, r.at("var/lib/dpkg/info/format"));
         },
         "dpkg_list:symlink_refused"},
    };
    for (const auto& c : cases) {
        CAPTURE(c.what);
        Root root;
        put_debian_status(root);
        root.put_text("var/lib/dpkg/info/libacl1.list", std::string{kAclList});
        root.put_text("var/lib/dpkg/info/libacl1:arm64.list", std::string{kAclList});
        c.setup(root);
        int calls = 0;
        const auto got = pkgdb::read_package_files(
            root.str(), "libacl1", pkgdb::Limits{}, {}, [&](int dir_fd, const char* name, std::size_t cap) {
                ++calls;
                return yuzu::shared::read_file_no_follow_at(dir_fd, name, cap);
            });
        CHECK(got.failure == c.failure);
        CHECK(got.instances.empty());
        CHECK_FALSE(got.database_found);
        CHECK(calls == 0);
    }
}

TEST_CASE("file list, dpkg: two architectures return two instances, each with its own list, and a ':arch' "
          "suffix picks one (edited real status)",
          "[pkgdb][file_list]") {
    Root root;
    std::string status = read_text(fixture("debian12", "status"));
    std::string amd64 = stanza_of(status, "libacl1");
    const auto arch = amd64.find("Architecture: arm64");
    REQUIRE(arch != std::string::npos);
    amd64.replace(arch, std::string_view{"Architecture: arm64"}.size(), "Architecture: amd64");
    root.put_text("var/lib/dpkg/status", status + "\n" + amd64 + "\n");
    put_format(root, "1\n");
    root.put_text("var/lib/dpkg/info/libacl1:arm64.list", "/.\n/arm\n");
    root.put_text("var/lib/dpkg/info/libacl1:amd64.list", "/.\n/amd\n");

    const auto both = pkgdb::read_package_files(root.str(), "libacl1", pkgdb::Limits{}, {});
    REQUIRE(both.failure.empty());
    REQUIRE(both.instances.size() == 2);
    std::map<std::string, std::vector<std::string>> by_arch;
    for (const auto& inst : both.instances)
        by_arch[inst.arch] = inst.files;
    CHECK(by_arch == std::map<std::string, std::vector<std::string>>{{"arm64", {"/arm"}}, {"amd64", {"/amd"}}});

    const auto one = pkgdb::read_package_files(root.str(), "libacl1:amd64", pkgdb::Limits{}, {});
    REQUIRE(one.failure.empty());
    REQUIRE(one.instances.size() == 1);
    CHECK(one.instances[0].arch == "amd64");
    CHECK(one.instances[0].files == std::vector<std::string>{"/amd"});

    pkgdb::Limits lim;
    lim.max_instances = 1;
    CHECK(pkgdb::read_package_files(root.str(), "libacl1", lim, {}).failure == "dpkg_status:row_cap");
}

TEST_CASE("file list, dpkg: a package that is not installed returns no instances and no failure",
          "[pkgdb][file_list]") {
    Root root;
    put_debian_status(root);
    // Names exactly as the caller spells them: no grammar and no case folding, so each is a roster miss. A
    // trailing ':' is an EMPTY architecture, which no stanza has.
    for (const char* name : {"no-such-package", "Bad_Name", "LIBACL1", "libacl1:ARM", "libacl1:", ":arm64"}) {
        CAPTURE(name);
        const auto got = pkgdb::read_package_files(root.str(), name, pkgdb::Limits{}, {});
        CHECK(got.failure.empty());
        CHECK(got.database_found);
        CHECK(got.instances.empty());
    }

    // A stanza that names the package in a state where only configuration remains is not an instance,
    // even with its list file still on disk (a broken state filter would return it).
    Root removed;
    removed.put_text("var/lib/dpkg/status", status_with_libacl1_removed());
    put_format(removed, "1\n");
    removed.put_text("var/lib/dpkg/info/libacl1:arm64.list", std::string{kAclList});
    const auto got = pkgdb::read_package_files(removed.str(), "libacl1", pkgdb::Limits{}, {});
    CHECK(got.failure.empty());
    CHECK(got.database_found);
    CHECK(got.instances.empty());
}

TEST_CASE("file list, dpkg: a package in a state that has files on disk is an instance carrying its state "
          "(edited real status)",
          "[pkgdb][file_list]") {
    for (const char* state :
         {"installed", "unpacked", "half-configured", "triggers-awaited", "triggers-pending", "half-installed"}) {
        CAPTURE(state);
        Root root;
        root.put_text("var/lib/dpkg/status", status_with_libacl1(std::string{"install ok "} + state));
        put_format(root, "1\n");
        root.put_text("var/lib/dpkg/info/libacl1:arm64.list", std::string{kAclList});
        const auto got = pkgdb::read_package_files(root.str(), "libacl1", pkgdb::Limits{}, {});
        REQUIRE(got.failure.empty());
        REQUIRE(got.instances.size() == 1);
        CHECK(got.instances[0].state == state);
        CHECK(got.instances[0].files == kAclFiles);

        // A fresh install that stopped before its list was written has none: a named failure in every
        // state, never an empty answer.
        Root no_list;
        no_list.put_text("var/lib/dpkg/status", status_with_libacl1(std::string{"install ok "} + state));
        put_format(no_list, "1\n");
        CHECK(pkgdb::read_package_files(no_list.str(), "libacl1", pkgdb::Limits{}, {}).failure ==
              "dpkg_list:unreadable");
    }
}

TEST_CASE("file list, dpkg: a root whose ONLY stanza is in a state with files still answers from dpkg "
          "(edited real status)",
          "[pkgdb][file_list]") {
    // No other stanza is installed, so nothing but this stanza's own state can open the dpkg path.
    for (const char* state :
         {"unpacked", "half-configured", "triggers-awaited", "triggers-pending", "half-installed"}) {
        CAPTURE(state);
        Root root;
        root.put_text("var/lib/dpkg/status",
                      stanza_of(status_with_libacl1(std::string{"install ok "} + state), "libacl1") + "\n");
        put_format(root, "1\n");
        root.put_text("var/lib/dpkg/info/libacl1:arm64.list", std::string{kAclList});
        const auto got = pkgdb::read_package_files(root.str(), "libacl1", pkgdb::Limits{}, {});
        REQUIRE(got.failure.empty());
        CHECK(got.database_found);
        REQUIRE(got.instances.size() == 1);
        CHECK(got.instances[0].state == state);
        CHECK(got.instances[0].files == kAclFiles);
    }
}

TEST_CASE("file list, dpkg: a root whose ONLY stanza is config-files has no dpkg database (edited real status)",
          "[pkgdb][file_list]") {
    Root root;
    root.put_text("var/lib/dpkg/status",
                  stanza_of(status_with_libacl1("deinstall ok config-files"), "libacl1") + "\n");
    put_format(root, "1\n");
    root.put_text("var/lib/dpkg/info/libacl1:arm64.list", std::string{kAclList});
    const auto got = pkgdb::read_package_files(root.str(), "libacl1", pkgdb::Limits{}, {});
    REQUIRE(got.failure.empty());
    CHECK_FALSE(got.database_found);
    CHECK(got.instances.empty());
}

TEST_CASE("file list, dpkg: a name outside the policy grammar is found by exact comparison", "[pkgdb][file_list]") {
    Root root;
    root.put_text("var/lib/dpkg/status", make_stanza("my_tool", "amd64") + make_stanza("r", "all") +
                                             make_stanza("libacl1", "arm64", "install ok installed", "same"));
    put_format(root, "1\n");
    root.put_text("var/lib/dpkg/info/my_tool.list", "/.\n/usr/bin/my_tool\n"); // HAND-BUILT lists
    root.put_text("var/lib/dpkg/info/r.list", "/.\n/usr/bin/R\n");
    root.put_text("var/lib/dpkg/info/libacl1:arm64.list", std::string{kAclList});
    const std::vector<std::pair<std::string, std::string>> wanted{
        {"my_tool", "/usr/bin/my_tool"}, {"r", "/usr/bin/R"}, {"my_tool:amd64", "/usr/bin/my_tool"}};
    for (const auto& [name, file] : wanted) {
        CAPTURE(name);
        const auto got = pkgdb::read_package_files(root.str(), name, pkgdb::Limits{}, {});
        REQUIRE(got.failure.empty());
        REQUIRE(got.instances.size() == 1);
        CHECK(got.instances[0].files == std::vector<std::string>{file});
    }
    CHECK(pkgdb::read_package_files(root.str(), "MY_TOOL", pkgdb::Limits{}, {}).instances.empty()); // exact
}

TEST_CASE("file list, dpkg: a matched stanza that cannot form a safe leaf is corrupt and nothing is opened",
          "[pkgdb][file_list]") {
    // HAND-BUILT hostile rosters: the path is formed only from the matched stanza, which is checked there.
    struct Case {
        const char* what;
        std::string stanza;
        const char* query;
    };
    const std::vector<Case> cases{
        {"a package name holding a slash", make_stanza("a/b", "amd64"), "a/b"},
        {"a package name that climbs out", make_stanza("../../etc/passwd", "amd64"), "../../etc/passwd"},
        {"an architecture that cannot be part of the leaf",
         make_stanza("pkg", "../x", "install ok installed", "same"), "pkg"},
        {"an empty architecture that would be part of the leaf",
         make_stanza("pkg", "", "install ok installed", "same"), "pkg"},
    };
    for (const auto& c : cases) {
        CAPTURE(c.what);
        Root root;
        root.put_text("var/lib/dpkg/status", c.stanza + make_stanza("other", "all"));
        put_format(root, "1\n");
        int calls = 0;
        const auto got = pkgdb::read_package_files(
            root.str(), c.query, pkgdb::Limits{}, {}, [&](int dir_fd, const char* name, std::size_t cap) {
                ++calls;
                return yuzu::shared::read_file_no_follow_at(dir_fd, name, cap);
            });
        CHECK(got.failure == "dpkg_list:corrupt");
        CHECK(got.instances.empty());
        CHECK(calls == 0);
    }
    // An architecture that is not part of the leaf is not looked at (dpkg accepts it).
    Root odd;
    odd.put_text("var/lib/dpkg/status", make_stanza("pkg", "A/B"));
    odd.put_text("var/lib/dpkg/info/pkg.list", "/.\n/usr/bin/pkg\n");
    const auto got = pkgdb::read_package_files(odd.str(), "pkg", pkgdb::Limits{}, {});
    REQUIRE(got.failure.empty());
    REQUIRE(got.instances.size() == 1);
    CHECK(got.instances[0].arch == "A/B");
}

TEST_CASE("file list, dpkg: an installed package with no list file fails dpkg_list:unreadable",
          "[pkgdb][file_list]") {
    Root root;
    put_debian_status(root);
    root.put_text("var/lib/dpkg/info/other.list", "/.\n");
    const auto got = pkgdb::read_package_files(root.str(), "libacl1", pkgdb::Limits{}, {});
    CHECK(got.failure == "dpkg_list:unreadable");
    CHECK(got.instances.empty());
    CHECK_FALSE(got.database_found);

    Root no_info_dir;
    put_debian_status(no_info_dir);
    CHECK(pkgdb::read_package_files(no_info_dir.str(), "libacl1", pkgdb::Limits{}, {}).failure ==
          "dpkg_list:unreadable");
}

TEST_CASE("file list, dpkg: a list file that is a symlink, a directory or a symlinked info directory is refused",
          "[pkgdb][file_list]") {
    Root link;
    put_debian_status(link);
    const auto target = link.put_text("elsewhere.list", "/.\n/stolen\n");
    fs::create_directories(link.at("var/lib/dpkg/info"));
    fs::create_symlink(target, link.at("var/lib/dpkg/info/libacl1.list"));
    const auto got = pkgdb::read_package_files(link.str(), "libacl1", pkgdb::Limits{}, {});
    CHECK(got.failure == "dpkg_list:symlink_refused");
    CHECK(got.instances.empty());

    Root dir;
    put_debian_status(dir);
    fs::create_directories(dir.at("var/lib/dpkg/info/libacl1.list"));
    CHECK(pkgdb::read_package_files(dir.str(), "libacl1", pkgdb::Limits{}, {}).failure == "dpkg_list:not_regular");

    Root info_link;
    put_debian_status(info_link);
    info_link.put_text("elsewhere/libacl1.list", std::string{kAclList});
    fs::create_directories(info_link.at("var/lib/dpkg"));
    fs::create_directory_symlink(info_link.at("elsewhere"), info_link.at("var/lib/dpkg/info"));
    CHECK(pkgdb::read_package_files(info_link.str(), "libacl1", pkgdb::Limits{}, {}).failure ==
          "dpkg_list:symlink_refused");
}

TEST_CASE("file list, dpkg: a damaged list is refused, not read as a shorter one", "[pkgdb][file_list]") {
    for (const char* text : {"/.\n/lib\n/lib/aarch64-li", // cut inside a line
                             "/.\n/lib\n\n/usr\n"}) {        // an empty filename
        CAPTURE(text);
        Root root;
        put_multiarch_root(root, text);
        const auto got = pkgdb::read_package_files(root.str(), "libacl1", pkgdb::Limits{}, {});
        CHECK(got.failure == "dpkg_list:corrupt");
        CHECK(got.instances.empty());
    }
    // A zero-byte list is what dpkg itself reads as a package with no files.
    Root empty;
    put_multiarch_root(empty, "");
    const auto got = pkgdb::read_package_files(empty.str(), "libacl1", pkgdb::Limits{}, {});
    REQUIRE(got.failure.empty());
    REQUIRE(got.instances.size() == 1);
    CHECK(got.instances[0].files.empty());
}

TEST_CASE("file list, dpkg: a list file above the byte cap fails with its cap cause", "[pkgdb][file_list]") {
    Root root;
    put_debian_status(root);
    root.put_text("var/lib/dpkg/info/libacl1.list", size_filler(20000));
    pkgdb::Limits lim;
    lim.dpkg_max_bytes = fs::file_size(root.at("var/lib/dpkg/status")) + 64; // the status still fits
    const auto got = pkgdb::read_package_files(root.str(), "libacl1", lim, {});
    CHECK(got.failure == "dpkg_list:oversized"); // one file over the cap
    CHECK(got.instances.empty());

    pkgdb::Limits few;
    few.max_files = 2;
    root.put_text("var/lib/dpkg/info/libacl1.list", "/.\n/a\n/b\n/c\n");
    CHECK(pkgdb::read_package_files(root.str(), "libacl1", few, {}).failure == "dpkg_list:row_cap");
}

TEST_CASE("file list, dpkg: lists that each fit the cap but together exceed the budget are byte_cap "
          "(edited real status)",
          "[pkgdb][file_list]") {
    Root root;
    std::string status = read_text(fixture("debian12", "status"));
    std::string amd64 = stanza_of(status, "libacl1");
    amd64.replace(amd64.find("Architecture: arm64"), std::string_view{"Architecture: arm64"}.size(),
                  "Architecture: amd64");
    const std::string both = status + "\n" + amd64 + "\n";
    root.put_text("var/lib/dpkg/status", both);
    put_format(root, "1\n");
    pkgdb::Limits lim;
    lim.dpkg_max_bytes = both.size() + 64; // the status still fits
    const std::string half = size_filler(static_cast<std::size_t>(lim.dpkg_max_bytes) / 2 + 100);
    REQUIRE(half.size() <= lim.dpkg_max_bytes);
    REQUIRE(half.size() * 2 > lim.dpkg_max_bytes);
    root.put_text("var/lib/dpkg/info/libacl1:arm64.list", half);
    root.put_text("var/lib/dpkg/info/libacl1:amd64.list", half);
    const auto got = pkgdb::read_package_files(root.str(), "libacl1", lim, {});
    CHECK(got.failure == "dpkg_list:byte_cap");
    CHECK(got.instances.empty());
    CHECK(pkgdb::read_package_files(root.str(), "libacl1:amd64", lim, {}).failure.empty()); // one fits
}

TEST_CASE("file list, dpkg: a pending update journal answers dpkg_updates:locked", "[pkgdb][file_list]") {
    Root root;
    put_multiarch_root(root);
    root.put_text("var/lib/dpkg/updates/0001", "Package: libacl1\n");
    const auto got = pkgdb::read_package_files(root.str(), "libacl1", pkgdb::Limits{}, {});
    CHECK(got.failure == "dpkg_updates:locked");
    CHECK(got.instances.empty());
}

TEST_CASE("file list, dpkg: a journal record planted between the status read and the list reads is locked",
          "[pkgdb][file_list]") {
    Root root;
    put_multiarch_root(root);
    int calls = 0;
    const auto got = pkgdb::read_package_files(
        root.str(), "libacl1", pkgdb::Limits{}, {},
        [&](int dir_fd, const char* name, std::size_t cap) {
            ++calls;
            root.put_text("var/lib/dpkg/updates/0002", "Package: libacl1\n"); // dpkg starts an upgrade
            return yuzu::shared::read_file_no_follow_at(dir_fd, name, cap);
        });
    CHECK(calls == 1); // the injected reader acted: one leaf, one read
    CHECK(got.failure == "dpkg_updates:locked");
    CHECK(got.instances.empty());
}

TEST_CASE("file list, dpkg: a status file replaced between the status read and the list reads is "
          "changed_during_read",
          "[pkgdb][file_list]") {
    Root root;
    put_multiarch_root(root);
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
    CHECK_FALSE(got.database_found);
}

TEST_CASE("file list, dpkg: a status file rewritten in place between the status read and the list reads is "
          "changed_during_read",
          "[pkgdb][file_list]") {
    Root root;
    put_multiarch_root(root);
    const auto status = root.at("var/lib/dpkg/status");
    const auto got = pkgdb::read_package_files(
        root.str(), "libacl1", pkgdb::Limits{}, {}, [&](int dir_fd, const char* name, std::size_t cap) {
            std::ofstream(status, std::ios::app) << "# appended in place, same inode\n";
            return yuzu::shared::read_file_no_follow_at(dir_fd, name, cap);
        });
    CHECK(got.failure == "dpkg_status:changed_during_read");
    CHECK(got.instances.empty());
}

TEST_CASE("file list, dpkg: a status.d file rewritten, added, removed or made and removed again between the "
          "stamps is dpkg_status_d:changed_during_read",
          "[pkgdb][file_list]") {
    const std::string control = "Package: extra-pkg\nVersion: 1.0\nArchitecture: all\n"; // HAND-BUILT, no Status
    const auto make = [&](const Root& root) {
        put_multiarch_root(root);
        root.put_text("var/lib/dpkg/status.d/extra-pkg", control);
        root.put_text("var/lib/dpkg/status.d/extra-pkg.md5sums", "d41d8cd98f00b204e9800998ecf8427e  x\n");
        root.put_text("var/lib/dpkg/status.d/.hidden", "not a package\n");
        root.put_text("var/lib/dpkg/info/extra-pkg.list", "/.\n/usr/share/extra\n");
    };
    const auto run = [&](const Root& root, const std::function<void(const Root&)>& act) {
        return pkgdb::read_package_files(root.str(), "libacl1", pkgdb::Limits{}, {},
                                         [&](int dir_fd, const char* name, std::size_t cap) {
                                             act(root);
                                             return yuzu::shared::read_file_no_follow_at(dir_fd, name, cap);
                                         });
    };

    SECTION("an untouched tree passes, and so does a change to an entry the status read skips") {
        Root root;
        make(root);
        const auto got = run(root, [](const Root& r) {
            r.put_text("var/lib/dpkg/status.d/extra-pkg.md5sums", "changed\n");
            r.put_text("var/lib/dpkg/status.d/.hidden", "changed too\n");
        });
        CHECK(got.failure.empty());
        CHECK(got.instances.size() == 1);
        const auto extra = pkgdb::read_package_files(root.str(), "extra-pkg", pkgdb::Limits{}, {});
        REQUIRE(extra.failure.empty()); // a status.d package is an instance too
        REQUIRE(extra.instances.size() == 1);
        CHECK(extra.instances[0].files == std::vector<std::string>{"/usr/share/extra"});
    }
    SECTION("a control file rewritten") {
        Root root;
        make(root);
        const auto got = run(root, [&](const Root& r) {
            r.put_text("var/lib/dpkg/status.d/extra-pkg", control + "Maintainer: a b\n");
        });
        CHECK(got.failure == "dpkg_status_d:changed_during_read");
        CHECK(got.instances.empty());
    }
    SECTION("a control file added") {
        Root root;
        make(root);
        const auto got = run(root, [&](const Root& r) {
            r.put_text("var/lib/dpkg/status.d/new-pkg", "Package: new-pkg\nVersion: 1\nArchitecture: all\n");
        });
        CHECK(got.failure == "dpkg_status_d:changed_during_read");
        CHECK(got.instances.empty());
    }
    SECTION("a control file removed") {
        Root root;
        make(root);
        const auto got = run(root, [](const Root& r) { fs::remove(r.at("var/lib/dpkg/status.d/extra-pkg")); });
        CHECK(got.failure == "dpkg_status_d:changed_during_read");
        CHECK(got.instances.empty());
    }
    SECTION("a control file made and removed again between the stamps") {
        Root root;
        make(root);
        // The directory's mtime goes into the past, so the entry's creation moves it whatever the
        // timestamp granularity.
        fs::last_write_time(root.at("var/lib/dpkg/status.d"),
                            fs::file_time_type::clock::now() - std::chrono::hours(1));
        const auto got = run(root, [](const Root& r) {
            fs::remove(r.put_text("var/lib/dpkg/status.d/gone-pkg",
                                  "Package: gone-pkg\nVersion: 1\nArchitecture: all\n"));
        });
        CHECK(got.failure == "dpkg_status_d:changed_during_read");
        CHECK(got.instances.empty());
    }
}

TEST_CASE("file list, dpkg: a stat error other than 'absent' fails the roster stamp", "[pkgdb][file_list]") {
    Root root;
    root.put_text("var/lib/dpkg", "a file where the dpkg directory belongs\n"); // ENOTDIR below it
    const auto got = pkgdb::read_package_files(root.str(), "libacl1", pkgdb::Limits{}, {});
    CHECK(got.failure == "dpkg_status:unreadable");
    CHECK(got.instances.empty());
    CHECK_FALSE(got.database_found);

    Root link; // a symlinked status.d is refused by name, as the status read refuses it
    link.put_text("elsewhere/pkg-a", "Package: pkg-a\nVersion: 1\nArchitecture: all\n");
    fs::create_directories(link.at("var/lib/dpkg"));
    fs::create_directory_symlink(link.at("elsewhere"), link.at("var/lib/dpkg/status.d"));
    CHECK(pkgdb::read_package_files(link.str(), "pkg-a", pkgdb::Limits{}, {}).failure ==
          "dpkg_status_d:symlink_refused");
}

TEST_CASE("file list, dpkg: an untouched tree passes the closing check and returns its list",
          "[pkgdb][file_list]") {
    Root root;
    put_multiarch_root(root);
    int calls = 0;
    const auto got = pkgdb::read_package_files(
        root.str(), "libacl1", pkgdb::Limits{}, {}, [&](int dir_fd, const char* name, std::size_t cap) {
            ++calls;
            return yuzu::shared::read_file_no_follow_at(dir_fd, name, cap);
        });
    CHECK(calls == 1); // the one leaf dpkg opens
    CHECK(got.failure.empty());
    REQUIRE(got.instances.size() == 1);
    CHECK(got.instances[0].files.size() == 3);
}

TEST_CASE("file list: the kept bound is one allowance across both databases", "[pkgdb][file_list]") {
    const auto gmp = oracle_files("fedora41").at("gmp");
    std::uint64_t dpkg_charge = 0;
    std::string list = "/.\n";
    for (const auto& path : gmp) {
        dpkg_charge += sizeof(std::string) + path.size();
        list += path + "\n";
    }

    Root rpm_only;
    install(rpm_only, kRpm[0]);
    // The least the rpm half needs on its own, found by bisection (its paths plus the package's strings).
    std::uint64_t low = dpkg_charge, high = dpkg_charge + 4096;
    while (low < high) {
        pkgdb::Limits lim;
        lim.file_list_max_kept_bytes = low + (high - low) / 2;
        if (pkgdb::read_package_files(rpm_only.str(), "gmp", lim, {}).failure.empty())
            high = lim.file_list_max_kept_bytes;
        else
            low = lim.file_list_max_kept_bytes + 1;
    }
    const std::uint64_t rpm_need = low;

    Root both;
    install(both, kRpm[0]);
    both.put_text("var/lib/dpkg/status", make_stanza("gmp", "amd64"));
    both.put_text("var/lib/dpkg/info/gmp.list", list);

    pkgdb::Limits lim;
    lim.file_list_max_kept_bytes = dpkg_charge + rpm_need - 1; // either half alone fits easily
    const auto over = pkgdb::read_package_files(both.str(), "gmp", lim, {});
    CHECK(over.failure == "rpm_sqlite:byte_cap");
    CHECK(over.instances.empty());

    lim.file_list_max_kept_bytes = dpkg_charge + rpm_need;
    const auto fits = pkgdb::read_package_files(both.str(), "gmp", lim, {});
    REQUIRE(fits.failure.empty());
    CHECK(fits.instances.size() == 2);
}

TEST_CASE("file list: a deadline callback that throws is an unreadable failure at whichever call it throws",
          "[pkgdb][file_list]") {
    // Enough rpm rows that sqlite's progress handler (every 1000 VM steps) is among the callers: it is
    // a C callback, so a throw that escaped it would end the process.
    Root root;
    install(root, kRpm[0]);
    double_rows(root.at("var/lib/rpm/rpmdb.sqlite"), 7); // 4 real rows become 512
    root.put_text("var/lib/dpkg/status", make_stanza("toolbox", "amd64"));
    root.put_text("var/lib/dpkg/info/toolbox.list", "/.\n/usr/bin/toolbox\n");

    std::size_t calls = 0;
    const auto counted = pkgdb::read_package_files(root.str(), "toolbox", pkgdb::Limits{},
                                                   [&calls] { ++calls; return false; });
    REQUIRE(counted.failure.empty());
    REQUIRE(calls > 0);

    // Throws once, on the nth call only: the failure must stay the named one, not become a timeout.
    for (std::size_t nth = 1; nth <= calls; ++nth) {
        CAPTURE(nth, calls);
        std::size_t seen = 0;
        const auto got = pkgdb::read_package_files(root.str(), "toolbox", pkgdb::Limits{},
                                                   [&seen, nth]() -> bool {
                                                       if (++seen == nth)
                                                           throw std::runtime_error("clock failed");
                                                       return false;
                                                   });
        REQUIRE(got.failure.ends_with(":unreadable"));
        CHECK(got.instances.empty());
        CHECK_FALSE(got.database_found);
    }
}

TEST_CASE("file list: both databases are queried, dpkg's instances first, and a failure in either returns "
          "nothing",
          "[pkgdb][file_list]") {
    Root both;
    install(both, kRpm[0]); // the real fedora41 database: basesystem, gmp, libssh-config, gpg-pubkey
    both.put_text("var/lib/dpkg/status", make_stanza("toolbox", "amd64") + make_stanza("gmp", "amd64"));
    both.put_text("var/lib/dpkg/info/toolbox.list", "/.\n/usr/bin/toolbox\n"); // HAND-BUILT
    both.put_text("var/lib/dpkg/info/gmp.list", "/.\n/usr/lib/libgmp-dpkg.so\n");

    const auto dpkg_name = pkgdb::read_package_files(both.str(), "toolbox", pkgdb::Limits{}, {});
    REQUIRE(dpkg_name.failure.empty());
    CHECK(dpkg_name.database_found);
    REQUIRE(dpkg_name.instances.size() == 1);
    CHECK(dpkg_name.instances[0].ecosystem == Eco::dpkg);
    CHECK(dpkg_name.instances[0].files == std::vector<std::string>{"/usr/bin/toolbox"});

    // An rpm name on a host that also carries an installed dpkg stanza is still found.
    const auto rpm_name = pkgdb::read_package_files(both.str(), "basesystem", pkgdb::Limits{}, {});
    REQUIRE(rpm_name.failure.empty());
    CHECK(rpm_name.database_found);
    REQUIRE(rpm_name.instances.size() == 1);
    CHECK(rpm_name.instances[0].ecosystem == Eco::rpm);
    CHECK(rpm_name.instances[0].state == "installed");

    const auto neither = pkgdb::read_package_files(both.str(), "no-such-package", pkgdb::Limits{}, {});
    CHECK(neither.failure.empty());
    CHECK(neither.database_found);
    CHECK(neither.instances.empty());

    // A name in both databases returns both, dpkg's first.
    const auto twice = pkgdb::read_package_files(both.str(), "gmp", pkgdb::Limits{}, {});
    REQUIRE(twice.failure.empty());
    REQUIRE(twice.instances.size() == 2);
    CHECK(twice.instances[0].ecosystem == Eco::dpkg);
    CHECK(twice.instances[0].files == std::vector<std::string>{"/usr/lib/libgmp-dpkg.so"});
    CHECK(twice.instances[1].ecosystem == Eco::rpm);
    CHECK(twice.instances[1].files == oracle_files("fedora41").at("gmp"));

    // max_instances counts across both databases.
    pkgdb::Limits one;
    one.max_instances = 1;
    const auto capped = pkgdb::read_package_files(both.str(), "gmp", one, {});
    CHECK(capped.failure == "rpm_sqlite:row_cap");
    CHECK(capped.instances.empty());
    CHECK_FALSE(capped.database_found);

    // An rpm database that cannot be read fails the whole answer, though dpkg's half was good.
    Root broken;
    broken.put_text("var/lib/dpkg/status", make_stanza("toolbox", "amd64"));
    broken.put_text("var/lib/dpkg/info/toolbox.list", "/.\n/usr/bin/toolbox\n");
    broken.put_text("var/lib/rpm/rpmdb.sqlite", "this is not a sqlite database, whatever its name says");
    const auto failed = pkgdb::read_package_files(broken.str(), "toolbox", pkgdb::Limits{}, {});
    CHECK(failed.failure.starts_with("rpm_sqlite:"));
    CHECK(failed.instances.empty());
    CHECK_FALSE(failed.database_found);
}

TEST_CASE("file list: a stale dpkg tree beside an rpm database does not hide it, and a dpkg host with no "
          "rpm database is answered by dpkg alone",
          "[pkgdb][file_list]") {
    // A dpkg tree whose only stanza is not an instance (config-files) beside an rpm database: rpm answers.
    Root stale;
    install(stale, kRpm[0]);
    stale.put_text("var/lib/dpkg/status", stanza_of(status_with_libacl1_removed(), "libacl1") + "\n");
    const auto rpm = pkgdb::read_package_files(stale.str(), "gmp", pkgdb::Limits{}, {});
    CHECK(rpm.failure.empty());
    CHECK(rpm.database_found);
    REQUIRE(rpm.instances.size() == 1);
    CHECK(rpm.instances[0].ecosystem == Eco::rpm);

    // dpkg alone: gmp is not a dpkg package here, and the three missing rpm directories are not a failure.
    Root dpkg_only;
    put_debian_status(dpkg_only);
    const auto dpkg = pkgdb::read_package_files(dpkg_only.str(), "gmp", pkgdb::Limits{}, {});
    CHECK(dpkg.failure.empty());
    CHECK(dpkg.database_found);
    CHECK(dpkg.instances.empty());
}

#else // _WIN32

#include <catch2/catch_test_macros.hpp>

// The reader is POSIX only; nothing to test here.

#endif // !_WIN32
