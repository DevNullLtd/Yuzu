/**
 * test_imprint_db.cpp -- Imprint's store (ADR-3019): the open path (owner-only file, quarantine on
 * positive corruption only, fail closed on every other failure), schema v1, and the byte budget
 * with admission, eviction, coalescing and trim.
 *
 * Real temp files (yuzu_test_ prefix): the open path is about the file. The budget cases use the
 * smallest workable budget and padded names, so a full store is a few thousand rows.
 */
#include <catch2/catch_test_macros.hpp>

#include "imprint_db.hpp"
#include "test_helpers.hpp"

#include <sqlite3.h>

#include <cerrno>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <vector>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace fs = std::filesystem;
using namespace yuzu::imprint;

namespace {

/// A temp directory that exists (TempDir only names it).
struct ScratchDir : yuzu::test::TempDir {
    explicit ScratchDir(std::string_view prefix) : yuzu::test::TempDir(prefix) {
        std::error_code ec;
        fs::create_directories(path, ec);
    }
};

struct RawCloser {
    void operator()(sqlite3* d) const { sqlite3_close(d); }
};
using RawDb = std::unique_ptr<sqlite3, RawCloser>;

RawDb raw_open(const fs::path& p) {
    sqlite3* d = nullptr;
    REQUIRE(sqlite3_open_v2(p.string().c_str(), &d, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                            nullptr) == SQLITE_OK);
    return RawDb{d};
}

void raw_exec(sqlite3* d, const char* sql) {
    char* err = nullptr;
    const int rc = sqlite3_exec(d, sql, nullptr, nullptr, &err);
    INFO(sql << " -> " << (err ? err : ""));
    sqlite3_free(err);
    REQUIRE(rc == SQLITE_OK);
}

std::string raw_text(sqlite3* d, const char* sql) {
    sqlite3_stmt* s = nullptr;
    REQUIRE(sqlite3_prepare_v2(d, sql, -1, &s, nullptr) == SQLITE_OK);
    std::string out;
    if (sqlite3_step(s) == SQLITE_ROW) {
        const auto* t = sqlite3_column_text(s, 0);
        out = t ? reinterpret_cast<const char*>(t) : "";
    }
    sqlite3_finalize(s);
    return out;
}

std::string read_bytes(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

void write_bytes(const fs::path& p, const std::string& bytes) {
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out << bytes;
}

/// Quarantined copies of `db` in its directory (`imprint.db.corrupt-<epoch>`, sidecars excluded).
std::vector<fs::path> quarantined_copies(const fs::path& db) {
    std::vector<fs::path> out;
    for (const auto& e : fs::directory_iterator(db.parent_path())) {
        const auto name = e.path().filename().string();
        if (name.starts_with(db.filename().string() + ".corrupt-") && !name.ends_with("-wal") &&
            !name.ends_with("-shm") && !name.ends_with("-journal"))
            out.push_back(e.path());
    }
    return out;
}

/// A healthy foreign-built store at `p` carrying a marker row, closed again.
void plant_healthy_store(const fs::path& p) {
    auto d = raw_open(p);
    raw_exec(d.get(), "PRAGMA journal_mode=WAL");
    raw_exec(d.get(), "CREATE TABLE marker(v TEXT); INSERT INTO marker VALUES ('healthy')");
}

} // namespace

TEST_CASE("imprint db: a fresh open creates schema v1 with the ruled defaults, owner-only",
          "[imprint][db][open]") {
    ScratchDir dir{"yuzu_test_imprint_open_"};
    const auto path = dir.path / "imprint.db";
    {
        auto db = ImprintDb::open(path);
        REQUIRE(db.has_value());
        const auto s = (*db)->settings();
        REQUIRE(s.has_value());
        CHECK(*s == Settings{});
        CHECK(s->enabled);
        CHECK(s->tags_enabled);
        CHECK(s->budget_bytes == 4294967296LL);
        CHECK(s->free_disk_floor_bytes == 1073741824LL);
    }
    auto d = raw_open(path);
    CHECK(raw_text(d.get(), "SELECT value FROM config WHERE key='schema_version'") == "1");
#ifndef _WIN32
    // POSIX mode 0600: the owner reads and writes, nobody else does.
    struct stat st {};
    REQUIRE(::stat(path.c_str(), &st) == 0);
    CHECK((st.st_mode & 0777) == 0600);
#endif
}

TEST_CASE("imprint db: settings round-trip and a bad row is an error, never a default",
          "[imprint][db][open]") {
    ScratchDir dir{"yuzu_test_imprint_settings_"};
    const auto path = dir.path / "imprint.db";
    {
        auto db = ImprintDb::open(path);
        REQUIRE(db.has_value());
        const Settings changed{false, false, 123 * kMiB, 7};
        REQUIRE((*db)->save_settings(changed).has_value());
        CHECK(*(*db)->settings() == changed);
    }
    {
        // A reopen keeps what was saved: the defaults are inserted only where a row is absent.
        auto db = ImprintDb::open(path);
        REQUIRE(db.has_value());
        CHECK((*db)->settings()->budget_bytes == 123 * kMiB);
    }
    auto d = raw_open(path);
    raw_exec(d.get(), "UPDATE config SET value='2' WHERE key='enabled'");
    auto db = ImprintDb::open(path);
    REQUIRE(db.has_value());
    const auto bad = (*db)->settings();
    REQUIRE_FALSE(bad.has_value());
    CHECK(bad.error().find("enabled") != std::string::npos);
}

TEST_CASE("imprint db: positive corruption is set aside and a fresh store is built",
          "[imprint][db][open][corruption]") {
    ScratchDir dir{"yuzu_test_imprint_corrupt_"};
    const auto path = dir.path / "imprint.db";
    const std::string garbage(8192, 'x'); // not a SQLite header: SQLITE_NOTADB
    write_bytes(path, garbage);

    auto db = ImprintDb::open(path);
    REQUIRE(db.has_value());
    CHECK((*db)->settings().has_value());
    const auto moved = quarantined_copies(path);
    REQUIRE(moved.size() == 1);
    CHECK(read_bytes(moved[0]) == garbage);
}

TEST_CASE("imprint db: an open that fails for any other reason moves nothing",
          "[imprint][db][open][corruption]") {
    // Class 13 (never move aside on a failed read). A database that could not be READ says
    // nothing about its health: each of these refuses the open and leaves the file as found.
    ScratchDir dir{"yuzu_test_imprint_failclosed_"};
    const auto path = dir.path / "imprint.db";
    plant_healthy_store(path);
    const std::string before = read_bytes(path);

    for (const int rc : {SQLITE_IOERR, SQLITE_CANTOPEN, SQLITE_PERM, SQLITE_FULL, SQLITE_READONLY,
                         SQLITE_PROTOCOL, SQLITE_NOMEM, SQLITE_BUSY, SQLITE_LOCKED,
                         SQLITE_IOERR_SHORT_READ}) {
        INFO("sqlite rc " << rc);
        OpenSeams seams;
        seams.integrity_rc = [rc] { return std::optional<int>{rc}; };
        auto refused = ImprintDb::open(path, seams);
        REQUIRE_FALSE(refused.has_value());
        CHECK(refused.error().find("not quarantined") != std::string::npos);
        CHECK(read_bytes(path) == before);
        CHECK(quarantined_copies(path).empty());
    }

    // The same through SQLite itself: another connection holds the file in rollback mode, so the
    // check waits out the busy timeout and reads busy, not corrupt.
    ScratchDir busy_dir{"yuzu_test_imprint_busy_"};
    const auto busy_path = busy_dir.path / "imprint.db";
    {
        auto d = raw_open(busy_path);
        raw_exec(d.get(), "CREATE TABLE marker(v TEXT); INSERT INTO marker VALUES ('healthy')");
    }
    const std::string busy_before = read_bytes(busy_path);
    auto holder = raw_open(busy_path);
    raw_exec(holder.get(), "BEGIN EXCLUSIVE");
    OpenSeams quick;
    quick.busy_timeout_ms = 50;
    auto busy = ImprintDb::open(busy_path, quick);
    REQUIRE_FALSE(busy.has_value());
    CHECK(busy.error().find("busy") != std::string::npos);
    raw_exec(holder.get(), "ROLLBACK"); // cutover-ok: the SQL statement
    CHECK(read_bytes(busy_path) == busy_before);
    CHECK(quarantined_copies(busy_path).empty());

    // The healthy file is still readable by this build afterwards.
    auto reopened = ImprintDb::open(path);
    REQUIRE(reopened.has_value());
    auto d = raw_open(path);
    CHECK(raw_text(d.get(), "SELECT v FROM marker") == "healthy");
}

TEST_CASE("imprint db: a file carrying another schema version is refused and left in place",
          "[imprint][db][open]") {
    ScratchDir dir{"yuzu_test_imprint_version_"};
    const auto path = dir.path / "imprint.db";
    { REQUIRE(ImprintDb::open(path).has_value()); }
    {
        auto d = raw_open(path);
        raw_exec(d.get(), "UPDATE config SET value='2' WHERE key='schema_version'");
    }
    auto refused = ImprintDb::open(path);
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().find("schema version 2") != std::string::npos);
    CHECK(quarantined_copies(path).empty());
}

#ifndef _WIN32
TEST_CASE("imprint db: a planted symbolic link at the store is refused and its target untouched",
          "[imprint][db][open][hardening]") {
    ScratchDir dir{"yuzu_test_imprint_link_"};
    const auto target = dir.path / "elsewhere.db";
    plant_healthy_store(target);
    const std::string before = read_bytes(target);
    const auto path = dir.path / "imprint.db";
    std::error_code ec;
    fs::create_symlink(target, path, ec);
    REQUIRE_FALSE(ec);

    auto refused = ImprintDb::open(path);
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().find("symbolic link") != std::string::npos);
    CHECK(read_bytes(target) == before);
    CHECK(quarantined_copies(path).empty());
}
#else
TEST_CASE("imprint db (Windows): a hard-linked store refuses the open",
          "[imprint][db][open][hardening]") {
    ScratchDir dir{"yuzu_test_imprint_hardlink_"};
    const auto path = dir.path / "imprint.db";
    { REQUIRE(ImprintDb::open(path).has_value()); }
    const auto alias = dir.path / "alias.db";
    std::error_code ec;
    fs::create_hard_link(path, alias, ec);
    if (ec)
        SKIP("the temp directory's volume has no hard links");

    auto refused = ImprintDb::open(path);
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().find("hard link") != std::string::npos);

    REQUIRE(fs::remove(alias)); // one name again: the next open works
    CHECK(ImprintDb::open(path).has_value());
}
#endif
