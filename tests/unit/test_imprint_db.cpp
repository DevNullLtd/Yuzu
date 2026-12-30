/**
 * test_imprint_db.cpp -- Imprint's store (ADR-3019): the open path (owner-only file, quarantine on
 * positive corruption only, fail closed on every other failure), schema v1, and the byte budget
 * with admission, eviction, coalescing and trim.
 *
 * Real temp files (yuzu_test_ prefix): the open path is about the file. The budget cases use the
 * smallest workable budget and padded names, so a full store is a few thousand rows.
 */
#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include "imprint_db.hpp"
#include "imprint_exclusions.hpp"
#include "imprint_find.hpp"
#include "imprint_maintenance.hpp"
#include "test_bounded_return.hpp"
#include "test_helpers.hpp"
#include "test_log_capture.hpp"
#include "win_acl_test_helpers.hpp" // empty off Windows

#include <sqlite3.h>
#include <utf8_path.hpp>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <future>
#include <iterator>
#include <limits>
#include <map>
#include <memory>
#include <semaphore>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace fs = std::filesystem;
using namespace yuzu::imprint;
using namespace std::chrono_literals; // NOLINT: the deadline cases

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

/// A change that names all four settings.
SettingsChange change_to(const Settings& s) {
    return {s.enabled, s.tags_enabled, s.budget_bytes, s.free_disk_floor_bytes};
}

/// A healthy foreign-built store at `p` carrying a marker row, closed again.
void plant_healthy_store(const fs::path& p) {
    auto d = raw_open(p);
    raw_exec(d.get(), "PRAGMA journal_mode=WAL");
    raw_exec(d.get(), "CREATE TABLE marker(v TEXT); INSERT INTO marker VALUES ('healthy')");
}

/// An absolute directory in the host's own spelling, for a list the store keeps: Windows takes only `X:/dir`.
std::string host_dir(std::string posix) {
#ifdef _WIN32
    return "C:" + posix;
#else
    return posix;
#endif
}

} // namespace

TEST_CASE("imprint db: a fresh open creates schema v4 with the ruled defaults, owner-only",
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
    CHECK(raw_text(d.get(), "SELECT value FROM config WHERE key='schema_version'") == "4");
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
        REQUIRE((*db)->update_settings(change_to(changed)).has_value());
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

TEST_CASE("imprint db: a settings change writes only the keys it names and answers what it stored",
          "[imprint][db][open]") {
    // A request that names no `enabled` must never put one back: a switch another call turned off
    // stays off, and the answer reports the stored switch, not a value read before the write.
    ScratchDir dir{"yuzu_test_imprint_settings_keys_"};
    const auto path = dir.path / "imprint.db";
    auto db = ImprintDb::open(path);
    REQUIRE(db.has_value());
    REQUIRE((*db)->update_settings(change_to(Settings{false, false, 123 * kMiB, 7})).has_value());

    auto raw = raw_open(path);
    raw_exec(raw.get(), "CREATE TABLE written(key TEXT);"
                        "CREATE TRIGGER log_write AFTER INSERT ON config "
                        "BEGIN INSERT INTO written VALUES (new.key); END");

    SettingsChange budget_only;
    budget_only.budget_bytes = 256 * kMiB;
    const auto answer = (*db)->update_settings(budget_only);
    REQUIRE(answer.has_value());
    CHECK(*answer == Settings{false, false, 256 * kMiB, 7}); // enabled stays off
    CHECK(raw_text(raw.get(), "SELECT group_concat(key) FROM written") == "budget_bytes,settings_generation");
    CHECK(*(*db)->settings() == *answer);

    // A change that names nothing writes nothing and answers the stored settings.
    CHECK(*(*db)->update_settings({}) == *answer);
    CHECK(raw_text(raw.get(), "SELECT count(*) FROM written") == "2");

    // A stored row that cannot be read keeps the whole change out: nothing is half written.
    raw_exec(raw.get(), "UPDATE config SET value='2' WHERE key='tags_enabled'");
    SettingsChange enable;
    enable.enabled = true;
    CHECK_FALSE((*db)->update_settings(enable).has_value());
    CHECK(raw_text(raw.get(), "SELECT value FROM config WHERE key='enabled'") == "0");
    // Naming the unreadable key replaces it, and the answer is readable again.
    SettingsChange repair;
    repair.tags_enabled = true;
    CHECK((*db)->update_settings(repair).has_value());
}

TEST_CASE("imprint db: the excluded directories are a stored setting that writes only when named",
          "[imprint][db][open]") {
    ScratchDir dir{"yuzu_test_imprint_excluded_"};
    const auto path = dir.path / "imprint.db";
    auto db = ImprintDb::open(path);
    REQUIRE(db.has_value());
    CHECK((*db)->settings()->excluded_dirs.empty()); // the default is no directory

    SettingsChange dirs_only;
    dirs_only.excluded_dirs = std::vector<std::string>{host_dir("/b/two"), host_dir("/a/one")};
    const auto stored = (*db)->update_settings(dirs_only);
    REQUIRE(stored.has_value());
    CHECK(stored->excluded_dirs == std::vector<std::string>{host_dir("/a/one"), host_dir("/b/two")}); // the one spelling
    CHECK(*(*db)->settings() == *stored);
    CHECK(stored->enabled);
    CHECK(stored->budget_bytes == kDefaultBudgetBytes);

    // A change that names the other keys leaves the list as it is, and the reverse.
    SettingsChange budget_only;
    budget_only.budget_bytes = 256 * kMiB;
    const auto after_budget = (*db)->update_settings(budget_only);
    REQUIRE(after_budget.has_value());
    CHECK(after_budget->excluded_dirs == stored->excluded_dirs);
    auto raw = raw_open(path);
    raw_exec(raw.get(), "CREATE TABLE written(key TEXT);"
                        "CREATE TRIGGER log_write AFTER INSERT ON config "
                        "BEGIN INSERT INTO written VALUES (new.key); END;"
                        "CREATE TRIGGER log_update AFTER UPDATE ON config "
                        "BEGIN INSERT INTO written VALUES (new.key); END");
    CHECK((*db)->update_settings(dirs_only).has_value());
    CHECK(raw_text(raw.get(), "SELECT group_concat(key) FROM written") == "excluded_dirs,settings_generation");

    // An empty list clears it.
    SettingsChange clear;
    clear.excluded_dirs = std::vector<std::string>{};
    CHECK((*db)->update_settings(clear)->excluded_dirs.empty());

    // A list the parser refuses is never stored.
    SettingsChange relative;
    relative.excluded_dirs = std::vector<std::string>{"not/absolute"};
    CHECK_FALSE((*db)->update_settings(relative).has_value());

    // A stored list that cannot be read is an error, never a default.
    raw_exec(raw.get(), "UPDATE config SET value='[\"relative\"]' WHERE key='excluded_dirs'");
    const auto bad = (*db)->settings();
    REQUIRE_FALSE(bad.has_value());
    CHECK(bad.error().find("excluded_dirs") != std::string::npos);
    raw_exec(raw.get(), "DELETE FROM config WHERE key='excluded_dirs'");
    CHECK_FALSE((*db)->settings().has_value()); // a missing row too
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
        raw_exec(d.get(), "UPDATE config SET value='1' WHERE key='schema_version'");
    }
    auto refused = ImprintDb::open(path);
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().find("schema version 1") != std::string::npos);
    CHECK(quarantined_copies(path).empty());
}

TEST_CASE("imprint db: a planted symbolic link at the store is refused and its target untouched",
          "[imprint][db][open][hardening]") {
    ScratchDir dir{"yuzu_test_imprint_link_"};
    const auto target = dir.path / "elsewhere.db";
    plant_healthy_store(target);
    const std::string before = read_bytes(target);
    const auto path = dir.path / "imprint.db";
    std::error_code ec;
    fs::create_symlink(target, path, ec);
    if (ec)
        SKIP("this host refuses a link: " << ec.message());

    auto refused = ImprintDb::open(path);
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().find("symbolic link") != std::string::npos);
    CHECK(read_bytes(target) == before);
    CHECK(quarantined_copies(path).empty());
}

TEST_CASE("imprint db: a link at a sidecar name is refused and its target untouched",
          "[imprint][db][open][hardening]") {
    // Class 2: the final-name check covers imprint.db, and each of the three sidecar names too.
    for (const char* sidecar : {"-wal", "-shm", "-journal"}) {
        INFO(sidecar);
        ScratchDir dir{"yuzu_test_imprint_sidelink_"};
        const auto target = dir.path / "elsewhere.bin";
        write_bytes(target, "not a store");
        const auto path = dir.path / "imprint.db";
        std::error_code ec;
        fs::create_symlink(target, fs::path{path.string() + sidecar}, ec);
        if (ec)
            SKIP("this host refuses a link: " << ec.message());

        auto refused = ImprintDb::open(path);
        REQUIRE_FALSE(refused.has_value());
        CHECK(refused.error().find("symbolic link") != std::string::npos);
        CHECK(refused.error().find(sidecar) != std::string::npos);
        CHECK(read_bytes(target) == "not a store");
        CHECK(quarantined_copies(path).empty());
    }
}

TEST_CASE("imprint db: a data directory reached through a link is opened through its target",
          "[imprint][db][open][hardening]") {
    // The documented rule (routed row clause 1): the directory is resolved once, so a link at the
    // directory itself is followed, and only the final name is held to NOFOLLOW.
    ScratchDir dir{"yuzu_test_imprint_dirlink_"};
    const auto real = dir.path / "real";
    fs::create_directories(real);
    const auto link = dir.path / "linked";
    std::error_code ec;
    fs::create_directory_symlink(real, link, ec);
    if (ec)
        SKIP("this host refuses a directory link: " << ec.message());

    auto opened = ImprintDb::open(link / "imprint.db");
    REQUIRE(opened.has_value());
    CHECK(fs::exists(real / "imprint.db"));
    CHECK((*opened)->settings().has_value());
    // The store names the directory with its links resolved, which is what the walk reaches the files under.
    CHECK((*opened)->resolved_dir() == fs::canonical(real));
    CHECK((*opened)->path().parent_path() == fs::canonical(real));
    CHECK((*opened)->configured_dir() == link);
}

TEST_CASE("imprint db: the log and the store are measured through the path SQLite holds, whatever a link later names",
          "[imprint][db][open]") {
    ScratchDir dir{"yuzu_test_imprint_relink_"};
    const auto first = dir.path / "first";
    const auto second = dir.path / "second";
    fs::create_directories(first);
    fs::create_directories(second);
    const auto link = dir.path / "linked";
    std::error_code ec;
    fs::create_directory_symlink(first, link, ec);
    if (ec)
        SKIP("this host refuses a directory link: " << ec.message());

    std::vector<fs::path> measured;
    OpenSeams seams;
    seams.wal_bytes = [&](const fs::path& main_file) -> std::optional<int64_t> {
        measured.push_back(main_file);
        return 0;
    };
    auto opened = ImprintDb::open(link / "imprint.db", seams);
    REQUIRE(opened.has_value());
    fs::remove(link);
    fs::create_directory_symlink(second, link, ec); // the link is repointed at another directory
    REQUIRE_FALSE(ec);
    CHECK((*opened)->storage_bytes().ok);
    REQUIRE_FALSE(measured.empty());
    CHECK(measured.back() == fs::canonical(first) / "imprint.db");
    CHECK((*opened)->path() == fs::canonical(first) / "imprint.db");
}

TEST_CASE("imprint db: a store in a directory with a non-ASCII name opens and keeps its settings",
          "[imprint][db][open]") {
    ScratchDir dir{"yuzu_test_imprint_utf8_"};
    const auto data = dir.path / std::filesystem::path{u8"d\u00e9-\u4e2d"};
    for (int pass = 0; pass < 2; ++pass) {
        auto opened = ImprintDb::open(data / "imprint.db");
        REQUIRE(opened.has_value());
        CHECK((*opened)->settings().has_value());
    }
    CHECK(std::filesystem::exists(data / "imprint.db")); // one file, under the directory's own name
}

TEST_CASE("imprint db: the store's directory is named to the walk in UTF-8 whatever its name holds",
          "[imprint][db][open]") {
    // The baseline keeps the store's own directory out of the index by naming it to the walk from both spellings
    // the store holds (imprint_plugin.cpp), and a directory that cannot be named leaves the baseline off.
    const std::string name = "d\xc3\xa9-\xe4\xb8\xad"; // e-acute, then a CJK character
    ScratchDir dir{"yuzu_test_imprint_utf8_name_"};
    const auto data = dir.path / yuzu::shared::path_from_utf8(name);
    auto opened = ImprintDb::open(data / "imprint.db");
    REQUIRE(opened.has_value());
    const auto resolved = normalise_dir(yuzu::shared::path_to_utf8((*opened)->resolved_dir()));
    const auto configured = normalise_dir(yuzu::shared::path_to_utf8((*opened)->configured_dir()));
    REQUIRE(resolved.has_value());
    REQUIRE(configured.has_value());
    CHECK(resolved->ends_with("/" + name)); // the bytes the directory was made with, not a code page's spelling
    CHECK(configured->ends_with("/" + name));
    CHECK(*configured == *normalise_dir(yuzu::shared::path_to_utf8(data)));
}

#ifndef _WIN32
namespace {

/// Enough coverage rows that listing them, or checking the store, runs well past the 1000 instructions
/// between two looks of the interrupt guard.
void add_many_coverage_rows(ImprintDb& db) {
    const auto volume = db.upsert_volume("key", "/vol", "ext4", false, 1);
    REQUIRE(volume.has_value());
    for (int i = 0; i < 600; ++i)
        REQUIRE(db.record_coverage(*volume, "/vol/d" + std::to_string(i), CoverageKind::failed, "r", 1, 1).has_value());
}

} // namespace

TEST_CASE("imprint db: a statement past the call deadline is interrupted and the store stays usable",
          "[imprint][db][deadline]") {
    ScratchDir dir{"yuzu_test_imprint_deadline_"};
    OpenSeams seams;
    {
        auto opened = ImprintDb::open(dir.path / "imprint.db");
        REQUIRE(opened.has_value());
        add_many_coverage_rows(**opened);
    }
    seams.call_deadline = 0ms;
    auto opened = ImprintDb::open(dir.path / "imprint.db", seams);
    REQUIRE(opened.has_value());
    CHECK_FALSE((*opened)->coverage(1).has_value());
    opened->reset();
    auto again = ImprintDb::open(dir.path / "imprint.db"); // no transaction was left open
    REQUIRE(again.has_value());
    CHECK((*again)->coverage(1).value().size() >= 600);
}

TEST_CASE("imprint db: the integrity check's deadline grows with the file", "[imprint][db][deadline]") {
    static_assert(store_open_deadline(0) == kStoreOpenDeadline);
    CHECK(store_open_deadline(1ull << 30) - kStoreOpenDeadline >= kStoreOpenDeadlinePerGiB);
    CHECK(store_open_deadline(4ull << 30) - kStoreOpenDeadline >= 4 * kStoreOpenDeadlinePerGiB);
    ScratchDir dir{"yuzu_test_imprint_open_scaled_"};
    const auto path = dir.path / "imprint.db";
    { REQUIRE(ImprintDb::open(path).has_value()); }
    const auto size = std::filesystem::file_size(path);
    std::vector<std::chrono::milliseconds> used;
    OpenSeams seams;
    seams.on_open_deadline = [&used](std::chrono::milliseconds allowed) { used.push_back(allowed); };
    REQUIRE(ImprintDb::open(path, seams).has_value());
    REQUIRE(used.size() == 1);
    CHECK(used[0] == store_open_deadline(size)); // the size of the file being checked
    CHECK(used[0] > kStoreOpenDeadline);
}

TEST_CASE("imprint db: an integrity check past its deadline fails the open and moves nothing",
          "[imprint][db][deadline]") {
    ScratchDir dir{"yuzu_test_imprint_open_deadline_"};
    {
        auto opened = ImprintDb::open(dir.path / "imprint.db");
        REQUIRE(opened.has_value());
        add_many_coverage_rows(**opened);
    }
    OpenSeams seams;
    seams.open_deadline = 0ms;
    CHECK_FALSE(ImprintDb::open(dir.path / "imprint.db", seams).has_value());
    for (const auto& e : std::filesystem::directory_iterator(dir.path))
        CHECK(e.path().filename().string().find(".corrupt-") == std::string::npos);
    CHECK(ImprintDb::open(dir.path / "imprint.db").has_value());
}

TEST_CASE("imprint db: a caller does not wait past the deadline, or past a stop, for a held store",
          "[imprint][db][deadline]") {
    for (const bool stop : {false, true}) {
        INFO(stop);
        ScratchDir dir{"yuzu_test_imprint_held_"};
        std::promise<void> release;
        auto gate = release.get_future().share();
        std::atomic<bool> held{false};
        OpenSeams seams;
        seams.wal_bytes = [gate, &held](const std::filesystem::path&) -> std::optional<int64_t> {
            held = true;
            gate.wait(); // a file system call that does not return, under the store lock
            return 0;
        };
        seams.call_deadline = stop ? std::chrono::milliseconds{10min} : std::chrono::milliseconds{200ms};
        auto db = ImprintDb::open(dir.path / "imprint.db", seams);
        REQUIRE(db.has_value());
        std::thread holder([&] { (void)(*db)->storage_bytes(); });
        std::atomic<bool> answered{false};
        std::thread waiter;
        const yuzu::test::ScopeExit join{[&] {
            release.set_value();
            holder.join();
            if (waiter.joinable())
                waiter.join();
        }};
        REQUIRE(yuzu::test::spin_until([&] { return held.load(); }));
        waiter = std::thread([&] { answered = !(*db)->settings().has_value(); });
        if (stop)
            (*db)->request_stop();
        // the waiter is refused while the store is still held
        CHECK(yuzu::test::spin_until([&] { return answered.load(); }));
    }
}

TEST_CASE("imprint db: a stop ends a wait for another connection's lock", "[imprint][db][deadline]") {
    ScratchDir dir{"yuzu_test_imprint_busy_stop_"};
    const auto path = dir.path / "imprint.db";
    std::atomic<bool> waiting{false};
    OpenSeams seams;
    seams.busy_timeout_ms = 600'000; // far past the wait below: only the stop can end the statement
    seams.call_deadline = 10min;
    seams.on_busy_wait = [&waiting] { waiting = true; };
    auto db = ImprintDb::open(path, seams);
    REQUIRE(db.has_value());
    auto holder = raw_open(path);
    raw_exec(holder.get(), "BEGIN IMMEDIATE");
    std::atomic<bool> answered{false};
    std::thread writer([&] {
        SettingsChange off;
        off.enabled = false;
        answered = !(*db)->update_settings(off).has_value();
    });
    const yuzu::test::ScopeExit join{[&] {
        (void)sqlite3_exec(holder.get(), "ROLLBACK", nullptr, nullptr, nullptr); // cutover-ok: the SQL statement
        writer.join();
    }};
    REQUIRE(yuzu::test::spin_until([&] { return waiting.load(); }));
    (*db)->request_stop();
    CHECK(yuzu::test::spin_until([&] { return answered.load(); }));
}

TEST_CASE("imprint db: a store closed after a stop leaves its log for the next open", "[imprint][db][deadline]") {
    ScratchDir dir{"yuzu_test_imprint_stop_close_"};
    const auto db = dir.path / "imprint.db";
    auto wal = db;
    wal += "-wal";
    {
        auto opened = ImprintDb::open(db);
        REQUIRE(opened.has_value());
        SettingsChange off;
        off.enabled = false;
        REQUIRE((*opened)->update_settings(off).has_value());
        (*opened)->request_stop();
        CHECK_FALSE((*opened)->settings().has_value()); // every later call is refused
    }
    std::error_code ec;
    CHECK(std::filesystem::file_size(wal, ec) > 0); // a checkpoint on close would have removed it
    auto again = ImprintDb::open(db);
    REQUIRE(again.has_value());
    CHECK_FALSE((*again)->settings().value().enabled);
}

TEST_CASE("imprint db: a store that cannot be made owner-only is not opened",
          "[imprint][db][open][hardening]") {
    // Class 1 (a hardening result is never discarded): the injected operation fails on the main
    // file, the open is refused, and the handle SQLite held is released, so a second connection can
    // take the file exclusively.
    ScratchDir dir{"yuzu_test_imprint_harden_main_"};
    const auto path = dir.path / "imprint.db";
    OpenSeams seams;
    std::vector<std::string> asked;
    seams.set_owner_only = [&](const fs::path& p) {
        asked.push_back(p.filename().string());
        return std::make_error_code(std::errc::operation_not_permitted);
    };
    auto refused = ImprintDb::open(path, seams);
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().find("imprint.db") != std::string::npos);
    CHECK(refused.error().find("owner-only") != std::string::npos);
    REQUIRE(asked.size() == 1); // the main file first, and nothing after the failure
    CHECK(asked[0] == "imprint.db");

    auto other = raw_open(path);
    raw_exec(other.get(), "BEGIN EXCLUSIVE");
    raw_exec(other.get(), "ROLLBACK"); // cutover-ok: the SQL statement
}

TEST_CASE("imprint db: an existing sidecar that cannot be made owner-only fails the open, an absent "
          "one does not",
          "[imprint][db][open][hardening]") {
    ScratchDir dir{"yuzu_test_imprint_harden_side_"};
    const auto path = dir.path / "imprint.db";
    auto ok_except = [&](std::string_view sidecar, std::errc cause) {
        OpenSeams seams;
        seams.set_owner_only = [&, sidecar, cause](const fs::path& p) -> std::error_code {
            if (p.filename().string() == std::string{"imprint.db"}.append(sidecar))
                return std::make_error_code(cause);
            return {};
        };
        return ImprintDb::open(path, seams);
    };
    for (const std::string_view sidecar : {"-wal", "-shm", "-journal"}) {
        INFO(sidecar);
        auto denied = ok_except(sidecar, std::errc::permission_denied);
        REQUIRE_FALSE(denied.has_value());
        CHECK(denied.error().find(sidecar) != std::string::npos);
        // A sidecar that is not there yet has nothing to harden.
        auto absent = ok_except(sidecar, std::errc::no_such_file_or_directory);
        CHECK(absent.has_value());
    }
    // The main file is never excused for being absent: it is created by the open.
    OpenSeams main_gone;
    main_gone.set_owner_only = [](const fs::path&) {
        return std::make_error_code(std::errc::no_such_file_or_directory);
    };
    CHECK_FALSE(ImprintDb::open(path, main_gone).has_value());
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

namespace {
namespace wa = yuzu::test::win_acl;

/// A directory carrying the inheritable Users ACE (as C:\ProgramData does), and the imprint.db
/// path inside it: a file SQLite created itself would inherit that ACE.
struct AclStore : wa::AclDbDir {
    AclStore() : wa::AclDbDir{"yuzu_test_imprint_acl_", "imprint.db"} {}
};
} // namespace

TEST_CASE("imprint db (Windows): a fresh store and its sidecars are created owner-only",
          "[imprint][db][open][hardening]") {
    AclStore d;
    auto opened = ImprintDb::open(d.db);
    REQUIRE(opened.has_value());
    REQUIRE((*opened)->upsert_volume("vol-a", "/vol/a", "ntfs", false, 1).has_value()); // log live
    for (const char* sfx : wa::kFiles)
        wa::assert_owner_only(d.file(sfx)); // exists (REQUIRE), so the sidecar half is not vacuous
}

TEST_CASE("imprint db (Windows): a world-readable store is re-secured on open",
          "[imprint][db][open][hardening]") {
    AclStore d;
    { REQUIRE(ImprintDb::open(d.db).has_value()); } // created, then closed
    wa::seed_users_ace(d.db, false);                // unprotected, Users can read
    REQUIRE_FALSE(wa::dacl_facts(d.db).dacl_protected);

    auto reopened = ImprintDb::open(d.db);
    REQUIRE(reopened.has_value());
    REQUIRE((*reopened)->upsert_volume("vol-a", "/vol/a", "ntfs", false, 1).has_value());
    for (const char* sfx : wa::kFiles)
        wa::assert_owner_only(d.file(sfx));
}

TEST_CASE("imprint db (Windows): an owner-only DACL that was not built refuses before anything "
          "is touched",
          "[imprint][db][open][hardening]") {
    AclStore d;
    { REQUIRE(ImprintDb::open(d.db).has_value()); } // created, then closed
    const auto listing = [&] {
        std::map<std::string, std::uintmax_t> entries;
        for (const auto& e : fs::directory_iterator(d.dir.path))
            entries[e.path().filename().string()] = e.is_regular_file() ? e.file_size() : 0;
        return entries;
    };
    const auto before_listing = listing();
    const auto before_bytes = wa::read_file(d.db);
    REQUIRE(before_listing.contains("imprint.db"));

    OpenSeams seams;
    seams.dacl_build_error = ERROR_ACCESS_DENIED;
    auto refused = ImprintDb::open(d.db, seams);
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().find("owner-only DACL for imprint.db was not built (error 5)") !=
          std::string::npos);
    CHECK(refused.error().find("imprint.db was not opened") != std::string::npos);
    CHECK(listing() == before_listing); // no sidecar created, nothing moved
    CHECK(wa::read_file(d.db) == before_bytes);
    CHECK(quarantined_copies(d.db).empty());
    CHECK(ImprintDb::open(d.db).has_value()); // the fault removed, the next open works
}

TEST_CASE("imprint db (Windows): a store that withholds WRITE_DAC is refused and stays in place",
          "[imprint][db][open][hardening]") {
    // Class 1: the pass cannot re-secure the file, and Imprint fails closed on that (the shared
    // pass reports hardening_incomplete; KvStore and Echo open such a store as they always did).
    AclStore d;
    wa::ShutOutGuard guard{d.dir.path};
    { REQUIRE(ImprintDb::open(d.db).has_value()); } // created, then closed
    wa::set_only_dacl(d.db, FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                      {wa::kSystem, wa::token_user_sid(), "S-1-3-4"});
    REQUIRE(wa::open_error(d.db, READ_CONTROL) == ERROR_SUCCESS);
    REQUIRE(wa::open_error(d.db, WRITE_DAC) == ERROR_ACCESS_DENIED);

    auto refused = ImprintDb::open(d.db);
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().find("owner-only") != std::string::npos);
    CHECK(refused.error().find("keeps its current ACL") != std::string::npos); // the cause is quoted
    CHECK(fs::exists(d.db));
    CHECK(quarantined_copies(d.db).empty());
    CHECK(wa::open_error(d.db, WRITE_DAC) == ERROR_ACCESS_DENIED); // it kept its ACL
}

TEST_CASE("imprint db (Windows): a foreign-owned store refuses the open and nothing is moved",
          "[imprint][db][open][hardening]") {
    AclStore d;
    { REQUIRE(ImprintDb::open(d.db).has_value()); } // created, then closed
    if (!wa::set_foreign_owner(d.db, wa::kUsers))
        SKIP("SeRestorePrivilege unavailable");

    auto refused = ImprintDb::open(d.db);
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().find("owner") != std::string::npos);
    CHECK(refused.error().find("imprint.db at ") != std::string::npos); // the label of the shared pass
    CHECK(quarantined_copies(d.db).empty());                           // refused, never set aside
    CHECK(fs::exists(d.db));

    REQUIRE(wa::hand_back(d.db)); // ours again: the next open works
    CHECK(ImprintDb::open(d.db).has_value());
}
#endif

TEST_CASE("imprint db: a volume takes exactly the six D6 states and `partial` is not one",
          "[imprint][db][schema]") {
    ScratchDir dir{"yuzu_test_imprint_volumes_"};
    const auto path = dir.path / "imprint.db";
    auto db = ImprintDb::open(path);
    REQUIRE(db.has_value());
    const auto id = (*db)->upsert_volume("vol-a", "/vol/a", "apfs", true, 100);
    REQUIRE(id.has_value());

    for (const auto state : {VolumeState::building, VolumeState::current, VolumeState::reconciling,
                             VolumeState::capped, VolumeState::unsupported, VolumeState::detached}) {
        INFO(to_string(state));
        REQUIRE((*db)->set_volume_state(*id, state, 200).has_value());
        CHECK((*db)->volume(*id)->state == state);
        CHECK(parse_volume_state(to_string(state)) == state);
    }
    CHECK_FALSE(parse_volume_state("partial").has_value());

    // The table itself refuses it too, whoever writes: the CHECK is the guard line.
    auto raw = raw_open(path);
    char* err = nullptr;
    const int rc = sqlite3_exec(
        raw.get(), "UPDATE volumes SET state = 'partial' WHERE volume_key = 'vol-a'", nullptr,
        nullptr, &err);
    sqlite3_free(err);
    CHECK(rc == SQLITE_CONSTRAINT);
    CHECK(raw_text(raw.get(), "SELECT state FROM volumes") == "detached");
}

TEST_CASE("imprint db: a new volume reads unset until the plugin sets a flag", "[imprint][db][schema]") {
    // Class 8: zero is a valid position and identity, so "unset" is its own flag, never 0.
    ScratchDir dir{"yuzu_test_imprint_unset_"};
    auto db = ImprintDb::open(dir.path / "imprint.db");
    REQUIRE(db.has_value());
    const auto id = (*db)->upsert_volume("vol-a", "/vol/a", "ext4", false, 100);
    REQUIRE(id.has_value());
    const auto v = (*db)->volume(*id);
    REQUIRE(v.has_value());
    CHECK(v->state == VolumeState::building);
    CHECK_FALSE(v->identity_established);
    CHECK_FALSE(v->notify_position_set);
    CHECK_FALSE(v->tag_capable);
    CHECK(v->tag_writes == 0);
    CHECK(v->tag_hits == 0);
    CHECK(v->tag_misses == 0);
    CHECK(v->tag_refusals == 0);
    CHECK(v->state_changed_at == 100);

    // A second report of the same volume refreshes the facts and keeps the state and the id.
    REQUIRE((*db)->set_volume_state(*id, VolumeState::current, 150).has_value());
    const auto again = (*db)->upsert_volume("vol-a", "/mnt/a", "ext4", true, 300);
    REQUIRE(again.has_value());
    CHECK(*again == *id);
    const auto refreshed = (*db)->volume(*id);
    CHECK(refreshed->mount_path == "/mnt/a");
    CHECK(refreshed->tag_capable);
    CHECK(refreshed->state == VolumeState::current);
    CHECK(refreshed->state_changed_at == 150);
    CHECK_FALSE((*db)->volume(999).has_value());
    CHECK_FALSE((*db)->set_volume_state(999, VolumeState::current, 1).has_value());
}

TEST_CASE("imprint db: a volume with no walk reads no progress, and the digest position starts at zero",
          "[imprint][db][schema]") {
    ScratchDir dir{"yuzu_test_imprint_progress_"};
    const auto path = dir.path / "imprint.db";
    auto db = ImprintDb::open(path);
    REQUIRE(db.has_value());
    const auto id = *(*db)->upsert_volume("vol-a", "/vol/a", "ext4", false, 1);
    const auto none = (*db)->progress(id);
    REQUIRE(none.has_value());
    CHECK_FALSE(none->has_value());
    CHECK_FALSE((*(*db)->progress(999)).has_value()); // a volume that does not exist has none either
    CHECK(*(*db)->digest_cursor() == DigestCursor{});

    // A stored row reads back whole, and the table refuses a phase that is not one of the two.
    auto raw = raw_open(path);
    raw_exec(raw.get(), "PRAGMA foreign_keys=ON");
    raw_exec(raw.get(), ("INSERT INTO baseline_progress(volume_id, phase, walk_cursor, policy, "
                         "volume_identity, stalls, updated_at) VALUES (" + std::to_string(id) +
                         ", 'enumerating', 'cur', '[]', 'ident', 2, 77)").c_str());
    const auto got = *(*db)->progress(id);
    REQUIRE(got.has_value());
    CHECK(*got == BaselineProgress{BaselinePhase::enumerating, "cur", "[]", "ident", 2, 77});
    CHECK(sqlite3_exec(raw.get(), ("UPDATE baseline_progress SET phase = 'done' WHERE volume_id = " +
                                   std::to_string(id)).c_str(), nullptr, nullptr, nullptr) ==
          SQLITE_CONSTRAINT);

    // The row goes with its volume.
    raw_exec(raw.get(), "DELETE FROM volumes");
    CHECK_FALSE((*(*db)->progress(id)).has_value());

    // A digest key that is missing or negative is an error, never a default.
    raw_exec(raw.get(), "UPDATE config SET value = '-1' WHERE key = 'digest_after_row'");
    CHECK_FALSE((*db)->digest_cursor().has_value());
    raw_exec(raw.get(), "DELETE FROM config WHERE key = 'digest_after_row'");
    CHECK_FALSE((*db)->digest_cursor().has_value());
}

namespace {
/// The fence for the settings as stored now.
WriteFence fence_now(ImprintDb& db) {
    return db.fenced_settings()->fence;
}
} // namespace

TEST_CASE("imprint db: a walk position is stored under the fence it was planned under",
          "[imprint][db][fence]") {
    ScratchDir dir{"yuzu_test_imprint_fence_"};
    auto db = ImprintDb::open(dir.path / "imprint.db");
    REQUIRE(db.has_value());
    const auto id = *(*db)->upsert_volume("vol-a", "/vol/a", "ext4", false, 1);

    // Unchanged settings: the position is stored, and a second begin starts the next pass.
    const auto fence = fence_now(**db);
    REQUIRE(*(*db)->begin_pass(fence, id, "ident-1", 10) == FencedWrite::stored);
    CHECK(**(*db)->progress(id) ==
          BaselineProgress{BaselinePhase::enumerating, "", fence.policy, "ident-1", 0, 10, 1, 0});
    {
        // The rows the walk wrote under the pass about to begin are deleted; standing rows and other passes stay.
        auto raw = raw_open(dir.path / "imprint.db");
        raw_exec(raw.get(), ("INSERT INTO coverage(volume_id, scope_path, kind, reason, entries, recorded_at, pass) "
                             "VALUES (" + std::to_string(id) + ", '/a', 'gap', 'x', 1, 1, 0), (" + std::to_string(id) +
                             ", '/b', 'gap', 'x', 1, 1, 1), (" + std::to_string(id) + ", '/c', 'gap', 'x', 1, 1, 2)")
                                .c_str());
    }
    REQUIRE(*(*db)->begin_pass(fence, id, "ident-2", 20) == FencedWrite::stored);
    CHECK(**(*db)->progress(id) ==
          BaselineProgress{BaselinePhase::enumerating, "", fence.policy, "ident-2", 0, 20, 2, 0});
    {
        auto raw = raw_open(dir.path / "imprint.db");
        CHECK(raw_text(raw.get(), "SELECT group_concat(scope_path, ',') FROM (SELECT scope_path FROM coverage "
                                  "ORDER BY scope_path)") == "/a,/b");
    }
    CHECK_FALSE((*db)->begin_pass(fence, 999, "x", 30).has_value()); // no such volume

    // The list changed after the work was planned: the old fence stores nothing.
    SettingsChange list;
    list.excluded_dirs = std::vector<std::string>{host_dir("/srv/x")};
    REQUIRE((*db)->update_settings(list).has_value());
    CHECK(*(*db)->begin_pass(fence, id, "ident-3", 40) == FencedWrite::stale);
    CHECK((*(*db)->progress(id))->volume_identity == "ident-2");
    // A fence taken from the new list stores.
    CHECK(*(*db)->begin_pass(fence_now(**db), id, "ident-3", 40) == FencedWrite::stored);

    // The switch is off: even a current fence stores nothing and the row stays.
    SettingsChange off;
    off.enabled = false;
    REQUIRE((*db)->update_settings(off).has_value());
    CHECK(*(*db)->begin_pass(fence_now(**db), id, "ident-4", 50) == FencedWrite::stale);
    CHECK((*(*db)->progress(id))->volume_identity == "ident-3");
}

TEST_CASE("imprint db: a store without the progress table gains it on open and keeps its rows",
          "[imprint][db][schema]") {
    ScratchDir dir{"yuzu_test_imprint_progress_open_"};
    const auto path = dir.path / "imprint.db";
    int64_t id = 0;
    {
        auto db = ImprintDb::open(path);
        REQUIRE(db.has_value());
        id = *(*db)->upsert_volume("vol-a", "/vol/a", "ext4", false, 1);
        const auto dir_row = *(*db)->ensure_dir(id, std::nullopt, "", 0, 0);
        FileInfo f;
        f.volume_id = id;
        f.incarnation_known = true;
        REQUIRE((*db)->add_path(*(*db)->put_file(f), dir_row, "kept").has_value());
        REQUIRE((*db)->update_settings(change_to(Settings{false, true, 321 * kMiB, 9})).has_value());
    }
    {
        auto raw = raw_open(path);
        raw_exec(raw.get(), "DROP TABLE baseline_progress");
        raw_exec(raw.get(), "DELETE FROM config WHERE key LIKE 'digest_%'");
    }
    auto db = ImprintDb::open(path);
    REQUIRE(db.has_value());
    CHECK(*(*db)->digest_cursor() == DigestCursor{});
    CHECK_FALSE((*(*db)->progress(id)).has_value());
    CHECK(*(*db)->entry_count() == 1);
    CHECK((*db)->volume(id)->volume_key == "vol-a");
    const auto kept = *(*db)->settings();
    CHECK(kept.budget_bytes == 321 * kMiB); // a stored setting is not put back to its default
    CHECK_FALSE(kept.enabled);
    auto raw = raw_open(path);
    CHECK(raw_text(raw.get(), "SELECT value FROM config WHERE key='schema_version'") == "4");
}

TEST_CASE("imprint db: coverage rows are one per volume, scope, kind and reason", "[imprint][db][schema]") {
    ScratchDir dir{"yuzu_test_imprint_coverage_"};
    auto db = ImprintDb::open(dir.path / "imprint.db");
    REQUIRE(db.has_value());
    const auto id = (*db)->upsert_volume("vol-a", "/vol/a", "ext4", false, 1);
    REQUIRE(id.has_value());
    REQUIRE((*db)->record_coverage(*id, "/vol/a/x", CoverageKind::excluded, "operator", 0, 10).has_value());
    REQUIRE((*db)->record_coverage(*id, "/vol/a/x", CoverageKind::evicted, "", 5, 11).has_value());
    REQUIRE((*db)->record_coverage(*id, "/vol/a/x", CoverageKind::evicted, "", 9, 12).has_value());
    const auto rows = (*db)->coverage(*id);
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 2);
    CHECK((*rows)[0].kind == "evicted");
    CHECK((*rows)[0].entries == 9); // the same scope and kind is refreshed, not duplicated
    CHECK((*rows)[0].recorded_at == 12);
    CHECK((*rows)[1].kind == "excluded");
    CHECK((*rows)[1].reason == "operator");
    CHECK((*rows)[1].pass == 0); // a row nothing stamped is a standing row
    CHECK((*db)->coverage(777)->empty());

    // Another reason on the same scope and kind is another row; neither replaces the other.
    REQUIRE((*db)->record_coverage(*id, "/vol/a/y", CoverageKind::failed, "root_unreadable", 0, 13).has_value());
    REQUIRE((*db)->record_coverage(*id, "/vol/a/y", CoverageKind::failed, "entry_unreadable", 2, 14).has_value());
    const auto both = (*db)->coverage(*id);
    REQUIRE(both.has_value());
    CHECK(std::ranges::count_if(*both, [](const CoverageRow& r) { return r.scope_path == "/vol/a/y"; }) == 2);
}

TEST_CASE("imprint db: a volume's walk position starts at the baseline pass with no idle slices",
          "[imprint][db][schema]") {
    ScratchDir dir{"yuzu_test_imprint_pass_"};
    auto db = ImprintDb::open(dir.path / "imprint.db");
    REQUIRE(db.has_value());
    const auto id = (*db)->upsert_volume("vol-a", "/vol/a", "ext4", false, 1);
    REQUIRE(id.has_value());
    BaselineProgress fresh;
    REQUIRE(fresh.pass == 1);
    REQUIRE(fresh.idle_slices == 0);
    auto raw = raw_open(dir.path / "imprint.db");
    raw_exec(raw.get(), ("INSERT INTO baseline_progress(volume_id, phase, walk_cursor, policy, updated_at) VALUES (" +
                         std::to_string(*id) + ", 'enumerating', '', '', 1)").c_str());
    const auto stored = (*db)->progress(*id);
    REQUIRE(stored.has_value());
    REQUIRE(stored->has_value());
    CHECK((*stored)->pass == 1);
    CHECK((*stored)->idle_slices == 0);
    CHECK(raw_text(raw.get(), "SELECT count(*) FROM dirs WHERE doomed <> 0") == "0");
}

namespace {

struct Store {
    ScratchDir dir;
    std::unique_ptr<ImprintDb> db;
    int64_t volume{0};
    int64_t root{0};
    explicit Store(std::string_view prefix, const OpenSeams& seams = {}) : dir(prefix) {
        auto opened = ImprintDb::open(dir.path / "imprint.db", seams);
        REQUIRE(opened.has_value());
        db = std::move(*opened);
        volume = *db->upsert_volume("vol-a", "/vol/a", "ext4", false, 1);
        root = *db->ensure_dir(volume, std::nullopt, "", 0, 0);
    }
    fs::path db_path() const { return dir.path / "imprint.db"; }
};

std::string count_of(const Store& s, const std::string& sql) {
    auto raw = raw_open(s.db_path());
    return raw_text(raw.get(), sql.c_str());
}

/// Fills the store through a second connection in ONE transaction (no per-row commit): `dirs`
/// directories under the root, each `files_per_dir` files whose names are padded to `name_bytes`.
/// Directory i has newest_change_at base + i, so a lower i is colder. The second connection has no
/// page ceiling: the fill is how a test reaches the cap.
void fill(const Store& s, int dirs, int files_per_dir, int name_bytes, int64_t base = 1000,
          int first_dir = 0) {
    auto raw = raw_open(s.db_path());
    raw_exec(raw.get(), "PRAGMA foreign_keys=ON; BEGIN IMMEDIATE");
    sqlite3_stmt* dir_stmt = nullptr;
    sqlite3_stmt* file_stmt = nullptr;
    sqlite3_stmt* path_stmt = nullptr;
    REQUIRE(sqlite3_prepare_v2(raw.get(), "INSERT INTO dirs(volume_id, parent_dir_row, name, depth, newest_change_at) VALUES (?1, ?2, ?3, 1, ?4)", -1, &dir_stmt, nullptr) == SQLITE_OK);
    REQUIRE(sqlite3_prepare_v2(raw.get(), "INSERT INTO files(volume_id, file_id, incarnation, incarnation_known, size, mtime_ns, hash_state, changed_at) VALUES (?1, ?2, 1, 1, 1, 1, 'pending', 1)", -1, &file_stmt, nullptr) == SQLITE_OK);
    REQUIRE(sqlite3_prepare_v2(raw.get(), "INSERT INTO paths(file_row, dir_row, name) VALUES (?1, ?2, ?3)", -1, &path_stmt, nullptr) == SQLITE_OK);
    const std::string pad(static_cast<std::size_t>(name_bytes), 'p');
    for (int d = first_dir; d < first_dir + dirs; ++d) {
        const std::string dname = "d" + std::to_string(d);
        sqlite3_bind_int64(dir_stmt, 1, s.volume);
        sqlite3_bind_int64(dir_stmt, 2, s.root);
        sqlite3_bind_text(dir_stmt, 3, dname.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(dir_stmt, 4, base + d);
        if (sqlite3_step(dir_stmt) != SQLITE_DONE)
            FAIL("fill: " << sqlite3_errmsg(raw.get()));
        sqlite3_reset(dir_stmt);
        const auto dir_row = sqlite3_last_insert_rowid(raw.get());
        for (int f = 0; f < files_per_dir; ++f) {
            std::uint8_t id[16] = {};
            id[0] = static_cast<std::uint8_t>(d & 0xff);
            id[1] = static_cast<std::uint8_t>((d >> 8) & 0xff);
            id[2] = static_cast<std::uint8_t>(f & 0xff);
            id[3] = static_cast<std::uint8_t>((f >> 8) & 0xff);
            id[4] = 0xAB; // not the all-zero identity
            sqlite3_bind_int64(file_stmt, 1, s.volume);
            sqlite3_bind_blob(file_stmt, 2, id, 16, SQLITE_TRANSIENT);
            if (sqlite3_step(file_stmt) != SQLITE_DONE)
            FAIL("fill: " << sqlite3_errmsg(raw.get()));
            sqlite3_reset(file_stmt);
            sqlite3_bind_int64(path_stmt, 1, sqlite3_last_insert_rowid(raw.get()));
            sqlite3_bind_int64(path_stmt, 2, dir_row);
            const std::string name = pad + std::to_string(f);
            sqlite3_bind_text(path_stmt, 3, name.c_str(), -1, SQLITE_TRANSIENT);
            if (sqlite3_step(path_stmt) != SQLITE_DONE)
            FAIL("fill: " << sqlite3_errmsg(raw.get()));
            sqlite3_reset(path_stmt);
        }
    }
    sqlite3_finalize(dir_stmt);
    sqlite3_finalize(file_stmt);
    sqlite3_finalize(path_stmt);
    raw_exec(raw.get(), "COMMIT");
}

} // namespace

TEST_CASE("imprint db: the volume root is stored once and a directory only gets newer",
          "[imprint][db][schema]") {
    Store s{"yuzu_test_imprint_dirs_"};
    const auto again = s.db->ensure_dir(s.volume, std::nullopt, "", 0, 0);
    REQUIRE(again.has_value());
    CHECK(*again == s.root);
    const auto child = s.db->ensure_dir(s.volume, s.root, "docs", 1, 50);
    REQUIRE(child.has_value());
    REQUIRE(s.db->ensure_dir(s.volume, s.root, "docs", 1, 20).has_value()); // an older change
    CHECK(count_of(s, "SELECT newest_change_at FROM dirs WHERE name='docs'") == "50");
    REQUIRE(s.db->ensure_dir(s.volume, s.root, "docs", 1, 90).has_value());
    CHECK(count_of(s, "SELECT newest_change_at FROM dirs WHERE name='docs'") == "90");
    CHECK(count_of(s, "SELECT count(*) FROM dirs") == "2");
}

TEST_CASE("imprint db: a zero file id and a zero incarnation are known values, not unset",
          "[imprint][db][schema]") {
    // Class 8: file id of sixteen zero bytes, incarnation 0 and incarnation_known=1 round-trip and
    // read apart from an incarnation that was never read.
    Store s{"yuzu_test_imprint_zero_"};
    FileInfo zero;
    zero.volume_id = s.volume;
    zero.incarnation = 0;
    zero.incarnation_known = true;
    zero.size = 10;
    const auto zero_row = s.db->put_file(zero);
    REQUIRE(zero_row.has_value());

    FileInfo unread;
    unread.volume_id = s.volume;
    unread.file_id[15] = 1;
    unread.incarnation_known = false;
    unread.size = 11;
    const auto unread_row = s.db->put_file(unread);
    REQUIRE(unread_row.has_value());
    CHECK(*unread_row != *zero_row);

    CHECK(count_of(s, "SELECT hex(file_id) || '/' || incarnation || '/' || incarnation_known FROM "
                      "files WHERE size = 10") == "00000000000000000000000000000000/0/1");
    CHECK(count_of(s, "SELECT incarnation_known FROM files WHERE size = 11") == "0");
    CHECK(count_of(s, "SELECT hash_state FROM files WHERE size = 10") == "pending");

    // The same identity again is the same row, refreshed.
    zero.size = 99;
    CHECK(*s.db->put_file(zero) == *zero_row);
    CHECK(count_of(s, "SELECT size FROM files WHERE file_row = " + std::to_string(*zero_row)) == "99");
    CHECK(count_of(s, "SELECT count(*) FROM files") == "2");

    // The table refuses an identity that is not sixteen bytes.
    auto raw = raw_open(s.db_path());
    CHECK(sqlite3_exec(raw.get(),
                       "INSERT INTO files(volume_id, file_id, incarnation, incarnation_known, size, "
                       "mtime_ns, hash_state, changed_at) VALUES (1, x'0102', 0, 1, 1, 1, 'pending', 1)",
                       nullptr, nullptr, nullptr) == SQLITE_CONSTRAINT);
}

namespace {

/// The continuity a test sighting carries: two bytes standing for the size and the times, so another
/// size or time reads as other evidence.
std::vector<std::uint8_t> continuity_for(const FileInfo& f) {
    return {1, static_cast<std::uint8_t>(f.size), static_cast<std::uint8_t>(f.mtime_ns & 0xff),
            static_cast<std::uint8_t>(f.changed_at)};
}

} // namespace

TEST_CASE("imprint db: a changed sighting re-arms pending, an unchanged one keeps the digest",
          "[imprint][db][files]") {
    // A sighting whose evidence differs drops the digest, its reason and its time and stores the new
    // continuity; one that changes nothing keeps them.
    Store s{"yuzu_test_imprint_rearm_"};
    FileInfo f;
    f.volume_id = s.volume;
    f.file_id[0] = 9;
    f.incarnation_known = true;
    f.incarnation = 4;
    f.size = 100;
    f.mtime_ns = 5000;
    f.continuity = continuity_for(f);
    const auto row = s.db->put_file(f);
    REQUIRE(row.has_value());
    const std::string where = " FROM files WHERE file_row = " + std::to_string(*row);
    const auto mark_hashed = [&] {
        auto raw = raw_open(s.db_path());
        raw_exec(raw.get(), ("UPDATE files SET hash_state = 'hashed', sha256 = zeroblob(32), "
                             "hashed_at = 77, hash_reason = 'kept' WHERE file_row = " +
                             std::to_string(*row))
                                .c_str());
    };
    mark_hashed();
    // The same evidence again: nothing about the file changed.
    REQUIRE(*s.db->put_file(f) == *row);
    CHECK(count_of(s, "SELECT hash_state || '/' || (sha256 IS NOT NULL) || '/' || hashed_at" + where) ==
          "hashed/1/77");

    for (const bool size_changed : {true, false}) {
        INFO(std::string{size_changed ? "size" : "mtime"});
        if (size_changed)
            f.size = 101;
        else
            f.mtime_ns = 5001;
        f.continuity = continuity_for(f);
        REQUIRE(*s.db->put_file(f) == *row);
        CHECK(count_of(s, "SELECT hash_state || '/' || (sha256 IS NULL) || '/' || hashed_at || '/' || '[' || "
                          "hash_reason || ']' || '/' || size || '/' || mtime_ns" + where) ==
              "pending/1/0/[]/" + std::to_string(f.size) + "/" + std::to_string(f.mtime_ns));
        CHECK(count_of(s, "SELECT hex(continuity)" + where) ==
              std::format("{:02X}{:02X}{:02X}{:02X}", f.continuity[0], f.continuity[1], f.continuity[2],
                          f.continuity[3]));
        mark_hashed();
    }
}

TEST_CASE("imprint db: a row skipped as a placeholder is re-armed by a local sighting",
          "[imprint][db][files]") {
    // A placeholder row holds no continuity, so a file seen again with bytes to read goes back to
    // pending; a row skipped for another reason stays as it is while the evidence is the same.
    Store s{"yuzu_test_imprint_placeholder_rearm_"};
    FileInfo f;
    f.volume_id = s.volume;
    f.file_id[0] = 12;
    f.incarnation_known = true;
    f.incarnation = 2;
    f.size = 100;
    f.mtime_ns = 5000;
    f.continuity = continuity_for(f);
    const auto row = *s.db->put_file(f);
    const std::string where = " FROM files WHERE file_row = " + std::to_string(row);
    const auto skip_as = [&](const char* reason, const std::string& continuity) {
        auto raw = raw_open(s.db_path());
        raw_exec(raw.get(), (std::string{"UPDATE files SET hash_state = 'skipped', hash_reason = '"} + reason +
                             "', continuity = " + continuity + " WHERE file_row = " + std::to_string(row))
                                .c_str());
    };
    skip_as("link", "(SELECT continuity FROM files WHERE file_row = " + std::to_string(row) + ")");
    REQUIRE(*s.db->put_file(f) == row);
    CHECK(count_of(s, "SELECT hash_state || '/' || hash_reason" + where) == "skipped/link");
    skip_as("placeholder", "NULL");
    REQUIRE(*s.db->put_file(f) == row);
    CHECK(count_of(s, "SELECT hash_state || '/' || '[' || hash_reason || ']'" + where) == "pending/[]");
}

namespace {

EnumeratedFile enumerated(std::string dir, std::string name, uint8_t id, int64_t size,
                          int64_t changed_at = 10) {
    EnumeratedFile e;
    e.dir = std::move(dir);
    e.name = std::move(name);
    e.file.file_id[0] = id;
    e.file.incarnation_known = true;
    e.file.incarnation = 1;
    e.file.size = size;
    e.file.mtime_ns = size * 1000;
    e.file.changed_at = changed_at;
    e.file.continuity = {1, static_cast<std::uint8_t>(size), static_cast<std::uint8_t>(changed_at)};
    return e;
}

BaselineProgress position(const WriteFence& fence, std::string cursor, int64_t stalls = 0) {
    return BaselineProgress{BaselinePhase::enumerating, std::move(cursor), fence.policy, "ident", stalls, 0};
}

} // namespace

TEST_CASE("imprint db: a slice prepares each entry statement once, however many entries it holds",
          "[imprint][db][enumeration]") {
    Store s{"yuzu_test_imprint_prepares_"};
    const auto fence = fence_now(*s.db);
    const auto prepared_by = [&](std::vector<EnumeratedFile> entries) {
        const auto before = s.db->slice_prepares();
        REQUIRE(*s.db->apply_enumeration(fence, s.volume, entries, {}, position(fence, "c"), 100) ==
                EnumerationStore::stored);
        return s.db->slice_prepares() - before;
    };
    const auto one = prepared_by({enumerated("d", "one", 1, 1)});
    CHECK(one > 0);
    std::vector<EnumeratedFile> many;
    for (uint8_t i = 2; i < 40; ++i)
        many.push_back(enumerated("d", "n" + std::to_string(i), i, i));
    CHECK(prepared_by(many) == one);
    // The same entries again write nothing: only the lookups are prepared, and once.
    const auto again = prepared_by(many);
    CHECK(again > 0);
    CHECK(again < one);
    for (auto& e : many)
        e.skipped_reason = "placeholder";
    CHECK(prepared_by(many) <= one);
}

TEST_CASE("imprint db: a slice of unchanged entries writes no file, name or directory row",
          "[imprint][db][enumeration]") {
    Store s{"yuzu_test_imprint_unchanged_slice_"};
    const auto fence = fence_now(*s.db);
    const std::vector<EnumeratedFile> entries{enumerated("a/b", "one", 1, 10, 50), enumerated("a", "two", 2, 20, 60),
                                              enumerated("", "top", 3, 30, 5)};
    REQUIRE(*s.db->apply_enumeration(fence, s.volume, entries, {}, position(fence, "c"), 100) ==
            EnumerationStore::stored);
    {
        auto raw = raw_open(s.db_path());
        raw_exec(raw.get(), "CREATE TABLE yuzu_test_tap(what TEXT);"
                            "CREATE TRIGGER yuzu_test_tap_f AFTER UPDATE ON files BEGIN INSERT INTO yuzu_test_tap VALUES('f'); END;"
                            "CREATE TRIGGER yuzu_test_tap_fi AFTER INSERT ON files BEGIN INSERT INTO yuzu_test_tap VALUES('fi'); END;"
                            "CREATE TRIGGER yuzu_test_tap_p AFTER UPDATE ON paths BEGIN INSERT INTO yuzu_test_tap VALUES('p'); END;"
                            "CREATE TRIGGER yuzu_test_tap_pi AFTER INSERT ON paths BEGIN INSERT INTO yuzu_test_tap VALUES('pi'); END;"
                            "CREATE TRIGGER yuzu_test_tap_d AFTER UPDATE ON dirs BEGIN INSERT INTO yuzu_test_tap VALUES('d'); END;"
                            "CREATE TRIGGER yuzu_test_tap_di AFTER INSERT ON dirs BEGIN INSERT INTO yuzu_test_tap VALUES('di'); END;");
    }
    REQUIRE(*s.db->apply_enumeration(fence, s.volume, entries, {}, position(fence, "c"), 200) ==
            EnumerationStore::stored);
    CHECK(count_of(s, "SELECT count(*) FROM yuzu_test_tap") == "0");
}

TEST_CASE("imprint db: a slice judges each file by its evidence and rearms only what changed",
          "[imprint][db][enumeration]") {
    Store s{"yuzu_test_imprint_judged_slice_"};
    const auto fence = fence_now(*s.db);
    const auto slice = [&](std::vector<EnumeratedFile> entries) {
        REQUIRE(*s.db->apply_enumeration(fence, s.volume, entries, {}, position(fence, "c"), 100) ==
                EnumerationStore::stored);
    };
    const auto hash_all = [&] {
        auto raw = raw_open(s.db_path());
        raw_exec(raw.get(), "UPDATE files SET hash_state = 'hashed', sha256 = zeroblob(32), hashed_at = 9");
    };
    const auto state_of = [&](const std::string& name) {
        return count_of(s, "SELECT f.hash_state || '/' || (f.sha256 IS NULL) FROM files f JOIN paths p USING (file_row) "
                           "WHERE p.name = '" + name + "'");
    };
    slice({enumerated("d", "kept", 1, 10), enumerated("d", "edited", 2, 10), enumerated("d", "linked", 3, 10),
           enumerated("d", "gone", 4, 10)});
    hash_all();
    // In place: the same file, another size. A new hard link: the same file with a later change time
    // and a second name. A replacement: another file under a name that held "gone".
    slice({enumerated("d", "kept", 1, 10), enumerated("d", "edited", 2, 11), enumerated("d", "linked", 3, 10, 99),
           enumerated("d", "twin", 3, 10, 99), enumerated("d", "gone", 5, 10)});
    CHECK(state_of("kept") == "hashed/0");
    CHECK(state_of("edited") == "pending/1");
    CHECK(state_of("linked") == "pending/1");
    CHECK(state_of("twin") == "pending/1");
    CHECK(count_of(s, "SELECT count(*) FROM paths WHERE file_row = (SELECT file_row FROM paths WHERE name = 'twin')") ==
          "2");
    CHECK(state_of("gone") == "pending/1");
    // The file that held "gone" lost its only name and its row went with it.
    CHECK(count_of(s, "SELECT count(*) FROM files") == "4");
    // A file renamed over a name: id 1 takes the name "edited", and the row that held that name is dropped.
    slice({enumerated("d", "edited", 1, 10)});
    CHECK(count_of(s, "SELECT count(*) FROM paths WHERE name = 'edited'") == "1");
    CHECK(count_of(s, "SELECT count(*) FROM files WHERE file_id = x'02000000000000000000000000000000'") == "0");
}

TEST_CASE("imprint db: one slice stores its entries, directories, coverage and position together",
          "[imprint][db][enumeration]") {
    Store s{"yuzu_test_imprint_enum_"};
    const auto fence = fence_now(*s.db);
    // Two names of one file (a hard link) in different directories, and a deeper directory whose
    // parent holds no entry of its own.
    auto linked_a = enumerated("docs", "a.txt", 1, 10, 50);
    auto linked_b = enumerated("docs/sub/deep", "b.txt", 1, 10, 60);
    auto other = enumerated("", "top", 2, 7, 5);
    const std::vector<EnumeratedFile> entries{linked_a, linked_b, other};
    const std::vector<CoverageNote> notes{{"/vol/a/secret", CoverageKind::failed, "entry_unreadable", 2}};
    const auto r = s.db->apply_enumeration(fence, s.volume, entries, notes, position(fence, "cursor-1"), 100);
    REQUIRE(r.has_value());
    CHECK(*r == EnumerationStore::stored);
    CHECK(count_of(s, "SELECT count(*) FROM files") == "2");
    CHECK(count_of(s, "SELECT count(*) FROM paths") == "3");
    CHECK(count_of(s, "SELECT count(*) FROM paths WHERE file_row = (SELECT file_row FROM files "
                      "WHERE file_id = x'01000000000000000000000000000000')") == "2");
    // The chain: root, docs, docs/sub, docs/sub/deep, each below the last, newest where entries sit.
    CHECK(count_of(s, "SELECT group_concat(d.name || ':' || d.depth || ':' || d.newest_change_at, ',') "
                      "FROM (SELECT * FROM dirs ORDER BY depth) d") == ":0:5,docs:1:50,sub:2:0,deep:3:60");
    CHECK(count_of(s, "SELECT kind || '/' || reason || '/' || entries FROM coverage") ==
          "failed/entry_unreadable/2");
    CHECK(**s.db->progress(s.volume) == BaselineProgress{BaselinePhase::enumerating, "cursor-1", fence.policy,
                                                         "ident", 0, 100});

    // The same slice again changes no row: names, files and directories are keyed.
    REQUIRE(*s.db->apply_enumeration(fence, s.volume, entries, notes, position(fence, "cursor-1"), 200) ==
            EnumerationStore::stored);
    CHECK(count_of(s, "SELECT count(*) FROM files") == "2");
    CHECK(count_of(s, "SELECT count(*) FROM paths") == "3");
    CHECK(count_of(s, "SELECT count(*) FROM dirs") == "4");
    CHECK(count_of(s, "SELECT count(*) FROM coverage") == "1");
}

TEST_CASE("imprint db: a slice that fails part way keeps nothing and leaves the earlier position",
          "[imprint][db][enumeration]") {
    Store s{"yuzu_test_imprint_enum_fail_"};
    const auto fence = fence_now(*s.db);
    REQUIRE(*s.db->apply_enumeration(fence, s.volume, std::vector{enumerated("kept", "k", 1, 1)}, {},
                                     position(fence, "before"), 10) == EnumerationStore::stored);
    {
        auto raw = raw_open(s.db_path());
        raw_exec(raw.get(), "CREATE TRIGGER boom BEFORE INSERT ON paths WHEN new.name = 'boom' "
                            "BEGIN SELECT RAISE(ABORT, 'boom'); END");
    }
    const std::vector<EnumeratedFile> batch{enumerated("new", "n1", 2, 2), enumerated("new", "boom", 3, 3),
                                            enumerated("new", "n2", 4, 4)};
    const auto r = s.db->apply_enumeration(fence, s.volume, batch,
                                           std::vector<CoverageNote>{{"/vol/a/x", CoverageKind::gap, "g", 0}},
                                           position(fence, "after"), 20);
    CHECK_FALSE(r.has_value());
    CHECK(count_of(s, "SELECT count(*) FROM paths") == "1");
    CHECK(count_of(s, "SELECT count(*) FROM files") == "1");
    CHECK(count_of(s, "SELECT count(*) FROM dirs WHERE name = 'new'") == "0");
    CHECK(count_of(s, "SELECT count(*) FROM coverage") == "0");
    CHECK((*s.db->progress(s.volume))->walk_cursor == "before");
}

TEST_CASE("imprint db: a slice planned under settings that are gone stores nothing",
          "[imprint][db][enumeration]") {
    Store s{"yuzu_test_imprint_enum_stale_"};
    const auto fence = fence_now(*s.db);
    REQUIRE(*s.db->apply_enumeration(fence, s.volume, std::vector{enumerated("d", "a", 1, 1)}, {},
                                     position(fence, "p1"), 10) == EnumerationStore::stored);
    const std::vector<EnumeratedFile> next{enumerated("d", "b", 2, 2)};

    SECTION("the list changed") {
        SettingsChange list;
        list.excluded_dirs = std::vector<std::string>{host_dir("/srv/x")};
        REQUIRE(s.db->update_settings(list).has_value());
    }
    SECTION("the switch is off") {
        SettingsChange off;
        off.enabled = false;
        REQUIRE(s.db->update_settings(off).has_value());
    }
    CHECK(*s.db->apply_enumeration(fence, s.volume, next, {}, position(fence, "p2"), 20) ==
          EnumerationStore::stale);
    CHECK(count_of(s, "SELECT count(*) FROM paths") == "1");
    CHECK((*s.db->progress(s.volume))->walk_cursor == "p1");
    // A position planned under another policy than the fence is a caller's defect, not a stale slice.
    CHECK_FALSE(s.db->apply_enumeration(fence, s.volume, next, {},
                                        BaselineProgress{BaselinePhase::enumerating, "p3", "other", "", 0, 0}, 30)
                    .has_value());
}

TEST_CASE("imprint db: coverage rows are keyed by reason and stamped with their pass", "[imprint][db][coverage]") {
    Store s{"yuzu_test_imprint_coverage_pass_"};
    const auto row = [&](const std::string& reason) {
        return count_of(s, "SELECT entries || '/' || pass FROM coverage WHERE scope_path = '/d' AND reason = '" +
                               reason + "'");
    };
    // Two reasons at one scope and kind are two rows.
    REQUIRE(s.db->record_coverage(s.volume, "/d", CoverageKind::failed, "entry_unreadable", 3, 10, 1).has_value());
    REQUIRE(s.db->record_coverage(s.volume, "/d", CoverageKind::failed, "root_unreadable", 0, 10, 1).has_value());
    CHECK(count_of(s, "SELECT count(*) FROM coverage") == "2");
    CHECK(row("entry_unreadable") == "3/1");
    // A count adds up within its pass and is replaced by the next pass's.
    REQUIRE(s.db->record_coverage(s.volume, "/d", CoverageKind::failed, "entry_unreadable", 4, 11, 1).has_value());
    CHECK(row("entry_unreadable") == "7/1");
    REQUIRE(s.db->record_coverage(s.volume, "/d", CoverageKind::failed, "entry_unreadable", 2, 12, 2).has_value());
    CHECK(row("entry_unreadable") == "2/2");
    // Any other row is replaced, and carries the pass that wrote it.
    REQUIRE(s.db->record_coverage(s.volume, "/d", CoverageKind::failed, "root_unreadable", 5, 13, 2).has_value());
    CHECK(row("root_unreadable") == "5/2");
    // A standing row (pass 0) is never taken over by a pass.
    REQUIRE(s.db->record_coverage(s.volume, "/d", CoverageKind::excluded, "operator_excluded", 1, 14).has_value());
    REQUIRE(s.db->record_coverage(s.volume, "/d", CoverageKind::excluded, "operator_excluded", 9, 15, 3).has_value());
    CHECK(row("operator_excluded") == "1/0");
}

TEST_CASE("imprint db: a counted coverage row needs a count, and a scope-level gap keeps zero as not known",
          "[imprint][db][coverage]") {
    Store s{"yuzu_test_imprint_coverage_zero_"};
    for (const char* reason : {"placeholder", "entry_unreadable"}) {
        for (const int64_t entries : {int64_t{0}, int64_t{-1}}) {
            INFO("reason=" << reason << " entries=" << entries);
            const auto refused =
                s.db->record_coverage(s.volume, "/d", CoverageKind::failed, reason, entries, 10, 1);
            REQUIRE_FALSE(refused.has_value());
            CHECK(refused.error().find("at least one entry") != std::string::npos);
        }
    }
    CHECK(count_of(s, "SELECT count(*) FROM coverage") == "0"); // nothing was stored
    // A row that is not a count says "not known" with 0, and the row's existence is the fact.
    for (const char* reason :
         {"position_lost", "directory_replaced", "walk_stalled", "volume_replaced", "coverage_full"}) {
        INFO("reason=" << reason);
        REQUIRE(s.db->record_coverage(s.volume, "/d", CoverageKind::gap, reason, 0, 10, 1).has_value());
    }
    CHECK(count_of(s, "SELECT count(*) FROM coverage WHERE entries = 0") == "5");
    REQUIRE(s.db->record_coverage(s.volume, "/d", CoverageKind::excluded, "placeholder", 1, 10, 1)
                .has_value()); // a count of one is a count
    CHECK(count_of(s, "SELECT entries FROM coverage WHERE reason = 'placeholder'") == "1");
}

TEST_CASE("imprint db: a refused slice replayed adds its counts once, and a scope listed again counts afresh",
          "[imprint][db][coverage]") {
    Store s{"yuzu_test_imprint_coverage_replay_"};
    const auto stale = fence_now(*s.db);
    SettingsChange list;
    list.excluded_dirs = std::vector<std::string>{host_dir("/srv/x")};
    REQUIRE(s.db->update_settings(list).has_value());
    const auto fence = fence_now(*s.db);
    const auto step = [&](const WriteFence& f, std::vector<CoverageNote> notes, std::vector<std::string> recount = {}) {
        return *s.db->apply_enumeration(f, s.volume, {}, notes, position(f, "c"), 100, {}, recount);
    };
    const std::vector<CoverageNote> counts{{"/r/d", CoverageKind::failed, "entry_unreadable", 3}};
    CHECK(step(stale, counts) == EnumerationStore::stale);
    CHECK(count_of(s, "SELECT count(*) FROM coverage") == "0");
    CHECK(step(fence, counts) == EnumerationStore::stored);
    CHECK(count_of(s, "SELECT entries FROM coverage") == "3");
    // The next slice of the same directory adds; a slice that lists it again from its start replaces.
    CHECK(step(fence, {{"/r/d", CoverageKind::failed, "entry_unreadable", 2}}) == EnumerationStore::stored);
    CHECK(count_of(s, "SELECT entries FROM coverage") == "5");
    CHECK(step(fence, {{"/r/d", CoverageKind::failed, "entry_unreadable", 4}}, {"/r/d"}) == EnumerationStore::stored);
    CHECK(count_of(s, "SELECT entries FROM coverage") == "4");
    // A scope's counts below it restart too, and a sibling with a like-spelled name does not.
    CHECK(step(fence, {{"/r/d/e", CoverageKind::failed, "entry_unreadable", 1}, {"/r/d2", CoverageKind::failed, "entry_unreadable", 7}}) ==
          EnumerationStore::stored);
    CHECK(step(fence, {}, {"/r/d"}) == EnumerationStore::stored);
    CHECK(count_of(s, "SELECT group_concat(scope_path || '=' || entries) FROM (SELECT * FROM coverage ORDER BY scope_path)") ==
          "/r/d2=7");
}

TEST_CASE("imprint db: a pass that reaches its end retires the rows an earlier pass wrote and this one did not",
          "[imprint][db][coverage]") {
    Store s{"yuzu_test_imprint_coverage_retire_"};
    fill(s, 2, 2, 20, 1000);
    const auto fence = fence_now(*s.db);
    const auto rows = [&] {
        return count_of(s, "SELECT group_concat(scope_path || ' ' || kind || ' p' || pass || ' n' || entries, '; ') "
                           "FROM (SELECT * FROM coverage ORDER BY scope_path, kind)");
    };
    const auto walk = [&](int64_t pass, BaselinePhase phase, std::vector<CoverageNote> notes) {
        auto at = position(fence, "c");
        at.phase = phase;
        at.pass = pass;
        return *s.db->apply_enumeration(fence, s.volume, {}, notes, at, 100);
    };
    // Two standing rows, written by the policy, and pass 1's own: a gap, one evicted directory, and one
    // directory evicted in part.
    REQUIRE(s.db->record_coverage(s.volume, "/vol/a/own", CoverageKind::excluded, "own_store", 0, 5).has_value());
    REQUIRE(s.db->record_coverage(s.volume, "/vol/a/skip", CoverageKind::excluded, "operator_excluded", 0, 5)
                .has_value());
    CHECK(walk(1, BaselinePhase::enumerating, {{"/vol/a/g", CoverageKind::gap, "stalled", 0}}) ==
          EnumerationStore::stored);
    REQUIRE(s.db->evict_coldest(s.volume, 100, 50)->scope == "/vol/a/d0");
    REQUIRE(s.db->evict_coldest(s.volume, 1, 51)->scope == "/vol/a/d1");
    CHECK(walk(1, BaselinePhase::enumerated, {}) == EnumerationStore::stored);
    const std::string all =
        "/vol/a/d0 evicted p1 n2; /vol/a/d1 evicted p1 n1; /vol/a/g gap p1 n0; /vol/a/own excluded p0 n0; "
        "/vol/a/skip excluded p0 n0";
    CHECK(rows() == all); // pass 1 retires nothing: no earlier pass wrote a row

    // Pass 2 walks: nothing is retired while it runs, and the budget evicts the rest of d1 again.
    REQUIRE(*s.db->begin_pass(fence, s.volume, "ident", 60) == FencedWrite::stored);
    REQUIRE(s.db->evict_coldest(s.volume, 100, 61)->scope == "/vol/a/d1");
    CHECK(walk(2, BaselinePhase::enumerating, {}) == EnumerationStore::stored);
    CHECK(rows() == "/vol/a/d0 evicted p1 n2; /vol/a/d1 evicted p2 n2; /vol/a/g gap p1 n0; /vol/a/own excluded p0 n0; "
                    "/vol/a/skip excluded p0 n0");

    // Pass 2 reaches its end: the gap and d0's rows are not true of it, d1 was stamped again and the standing
    // rows are the policy's to retire.
    CHECK(walk(2, BaselinePhase::enumerated, {}) == EnumerationStore::stored);
    CHECK(rows() == "/vol/a/d1 evicted p2 n2; /vol/a/own excluded p0 n0; /vol/a/skip excluded p0 n0");
    CHECK(walk(2, BaselinePhase::enumerated, {}) == EnumerationStore::stored);
    CHECK(rows() == "/vol/a/d1 evicted p2 n2; /vol/a/own excluded p0 n0; /vol/a/skip excluded p0 n0");
}

TEST_CASE("imprint db: a volume's facts are counted from the store and settled into its state",
          "[imprint][db][verdict]") {
    Store s{"yuzu_test_imprint_settle_"};
    fill(s, 2, 1, 20, 1000);
    const auto fence = fence_now(*s.db);
    const auto stale = fence_now(*s.db);
    {
        SettingsChange change;
        change.excluded_dirs = std::vector<std::string>{host_dir("/srv/x")};
        REQUIRE(s.db->update_settings(change).has_value()); // the fence taken above is stale now
    }
    const auto live = fence_now(*s.db);
    const auto at = [&](int64_t pass, BaselinePhase phase) {
        auto p = position(live, "c");
        p.phase = phase;
        p.pass = pass;
        return p;
    };
    // A volume added and not yet walked reads its baseline.
    auto facts = *s.db->volume_facts(s.volume);
    CHECK(facts.pass == 1);
    CHECK(facts.walking);
    CHECK(facts.state == VolumeState::building);
    CHECK_FALSE(facts.capped);

    // A second pass that ended with a gap, a failed scope, an evicted directory and a doomed one.
    REQUIRE(*s.db->apply_enumeration(live, s.volume, {},
                                     std::vector<CoverageNote>{{"/vol/a/g", CoverageKind::gap, "stalled", 0},
                                                               {"/vol/a/f", CoverageKind::failed, "entry_unreadable", 2},
                                                               {"/vol/a/x", CoverageKind::excluded, "operator_excluded", 1}},
                                     at(2, BaselinePhase::enumerated), 10) == EnumerationStore::stored);
    REQUIRE(s.db->evict_coldest(s.volume, 100, 11).has_value());
    const auto doomed = std::vector<int64_t>{*s.db->ensure_dir(s.volume, s.root, "d1", 1, 1)};
    REQUIRE(*s.db->doom_dirs(live, s.volume, doomed, 12) == FencedWrite::stored);
    facts = *s.db->volume_facts(s.volume);
    CHECK(facts.pass == 2);
    CHECK_FALSE(facts.walking);
    CHECK(facts.gaps == 1);
    CHECK(facts.failed == 1);
    CHECK(facts.evicted == 1);
    CHECK(facts.unadmitted == 0); // an excluded row is no fact about the pass
    CHECK(facts.doomed_dirs == 1);

    // A stale fence settles nothing; a live one writes the state the facts say, once.
    REQUIRE(s.db->set_volume_state(s.volume, VolumeState::building, 15).has_value()); // a state the facts do not say
    CHECK_FALSE(s.db->settle_volume_state(stale, s.volume, 20)->has_value());
    CHECK(s.db->volume(s.volume)->state == VolumeState::building);
    const auto settled = s.db->settle_volume_state(live, s.volume, 21);
    REQUIRE(settled->has_value());
    CHECK((*settled)->state == VolumeState::building); // what it read: the state before
    CHECK(s.db->volume(s.volume)->state == VolumeState::reconciling);
    CHECK(s.db->volume(s.volume)->state_changed_at == 21);
    CHECK(s.db->volume(s.volume)->coverage_generation == 0);
    REQUIRE(s.db->settle_volume_state(live, s.volume, 22)->has_value());
    CHECK(s.db->volume(s.volume)->state_changed_at == 21); // nothing differed: nothing was written

    // Once nothing is left out the pass reads current and its number is the last clean pass.
    REQUIRE(*s.db->apply_enumeration(live, s.volume, {}, {}, at(3, BaselinePhase::enumerated), 30) ==
            EnumerationStore::stored); // retires pass 2's rows
    {
        auto raw = raw_open(s.db_path());
        raw_exec(raw.get(), "DELETE FROM coverage WHERE kind IN ('gap', 'failed', 'evicted', 'unadmitted'); "
                            "UPDATE dirs SET doomed = 0");
    }
    REQUIRE(s.db->settle_volume_state(live, s.volume, 31)->has_value());
    CHECK(s.db->volume(s.volume)->state == VolumeState::current);
    CHECK(s.db->volume(s.volume)->coverage_generation == 3);
    CHECK(s.db->volume(s.volume)->state_changed_at == 31);
    // The cap holding reads capped, and the facts read it from the stored state.
    REQUIRE(s.db->set_volume_state(s.volume, VolumeState::capped, 40).has_value());
    CHECK(s.db->volume_facts(s.volume)->capped);
    REQUIRE(s.db->settle_volume_state(live, s.volume, 41)->has_value());
    CHECK(s.db->volume(s.volume)->state == VolumeState::capped);
}

TEST_CASE("imprint db: the device's facts count each row and file under its reason", "[imprint][db][verdict]") {
    Store s{"yuzu_test_imprint_device_facts_"};
    const auto other = *s.db->upsert_volume("vol-b", "/vol/b", "ntfs", false, 2);
    const auto gone = *s.db->upsert_volume("vol-c", "/vol/c", "ntfs", false, 3);
    fill(s, 1, 6, 20, 1000);
    {
        auto raw = raw_open(s.db_path());
        raw_exec(raw.get(), "UPDATE files SET hash_state = 'unreadable' WHERE file_row IN (1, 2); "
                            "UPDATE files SET hash_state = 'unstable' WHERE file_row = 3; "
                            "UPDATE files SET hash_state = 'skipped' WHERE file_row IN (4, 5)");
    }
    REQUIRE(s.db->set_volume_state(other, VolumeState::unsupported, 4).has_value());
    REQUIRE(s.db->set_volume_state(gone, VolumeState::detached, 5).has_value());
    REQUIRE(s.db->record_coverage(s.volume, "/vol/a/p", CoverageKind::excluded, "placeholder", 7, 6).has_value());
    REQUIRE(s.db->record_coverage(s.volume, "/vol/a/o", CoverageKind::excluded, "operator_excluded", 1, 6).has_value());
    REQUIRE(s.db->record_coverage(s.volume, "/vol/a/s", CoverageKind::gap, "walk_stalled", 0, 6).has_value());
    REQUIRE(s.db->record_coverage(s.volume, "/vol/a/e", CoverageKind::evicted, "", 9, 6).has_value());
    // A volume the index does not walk is counted by its state alone.
    REQUIRE(s.db->record_coverage(other, "/vol/b", CoverageKind::excluded, "not_fixed", 1, 6).has_value());
    const auto facts = s.db->device_facts();
    REQUIRE(facts.has_value());
    const auto verdict = verdict_of(*facts);
    CHECK_FALSE(verdict.complete);
    CHECK(verdict.count(Reason::placeholder) == 7);
    CHECK(verdict.count(Reason::excluded) == 1);
    CHECK(verdict.count(Reason::failed) == 1);
    CHECK(verdict.count(Reason::evicted) == 9);
    CHECK(verdict.count(Reason::pending) == 1);
    CHECK(verdict.count(Reason::unreadable) == 2);
    CHECK(verdict.count(Reason::unstable) == 1);
    CHECK(verdict.count(Reason::skipped) == 2);
    CHECK(verdict.count(Reason::unsupported) == 1);
    CHECK(verdict.count(Reason::detached) == 1);
    CHECK(verdict.count(Reason::reconciling) == 1); // the volume that is still building
}

TEST_CASE("imprint db: absent_in_range answers the stored names and directories a listing lacks",
          "[imprint][db][enumeration]") {
    Store s{"yuzu_test_imprint_absent_"};
    const auto fence = fence_now(*s.db);
    REQUIRE(*s.db->apply_enumeration(fence, s.volume,
                                     std::vector{enumerated("d", "a", 1, 1), enumerated("d", "b", 2, 2),
                                                 enumerated("d", "c", 3, 3), enumerated("d/sub", "x", 4, 4),
                                                 enumerated("d/gone", "y", 5, 5), enumerated("d/linked", "z", 6, 6)},
                                     {}, position(fence, "c"), 100) == EnumerationStore::stored);
    const auto absent = [&](const NameRange& range, std::vector<ListedName> listed, std::size_t limit = 100,
                            std::string_view dir = "d") {
        const auto rows = s.db->absent_in_range(s.volume, dir, range, listed, limit);
        REQUIRE(rows.has_value());
        std::string out;
        for (const auto& r : *rows)
            out += (out.empty() ? "" : ",") + std::string{r.is_dir ? "dir:" : ""} + r.name;
        return out;
    };
    const ListedName a{"a", true, false}, c{"c", true, false}, sub{"sub", false, true};
    // A deleted file and two deleted subdirectories.
    CHECK(absent({}, {a, c, sub}) == "b,dir:gone,dir:linked");
    // A file replaced by a link (listed, but not a file) and a directory replaced by a file are absent too.
    CHECK(absent({}, {a, {"b", false, false}, c, {"gone", true, false}, {"linked", false, true}, sub}) ==
          "b,dir:gone");
    // A name the walk could not stamp is still a file of the listing, and an entry it could not search keeps both.
    CHECK(absent({}, {a, {"b", true, false}, c, {"gone", true, true}, {"linked", true, true}, sub}) == "");
    // At most limit + 1 rows.
    CHECK(absent({}, {a, c, sub}, 1) == "b,dir:gone");
    CHECK(absent({}, {a, c, sub}, 0) == "b");
    // A range holds only the names inside it.
    CHECK(absent({"", false, std::string{"b"}}, {a}) == "b");
    CHECK(absent({"a", false, std::string{"b"}}, {}) == "b");
    CHECK(absent({"b", true, std::string{"b"}}, {}) == "b");
    CHECK(absent({"b", false, std::string{"b"}}, {}) == "");
    CHECK(absent({"z", false, std::nullopt}, {}) == "");
    // A directory that is not stored holds nothing; one already marked for removal is not answered again.
    CHECK(absent({}, {}, 100, "nowhere") == "");
    CHECK(absent({}, {}, 100, "d/sub") == "x");
    const auto gone = s.db->child_dirs_page(s.volume, **s.db->root_dir(s.volume), "", 100);
    REQUIRE(gone.has_value());
    REQUIRE(!gone->empty());
    const auto d_row = gone->front().dir_row;
    const auto children = s.db->child_dirs_page(s.volume, d_row, "", 100);
    REQUIRE(children.has_value());
    std::vector<int64_t> doomed;
    for (const auto& ch : *children)
        if (ch.name == "gone")
            doomed.push_back(ch.dir_row);
    REQUIRE(doomed.size() == 1);
    REQUIRE(*s.db->doom_dirs(fence, s.volume, doomed, 1) == FencedWrite::stored);
    CHECK(absent({}, {a, c, sub}) == "b,dir:linked");
}

TEST_CASE("imprint db: a removal held while its row id went to another directory's entry removes nothing",
          "[imprint][db][enumeration][notify]") {
    Store s{"yuzu_test_imprint_reused_row_"};
    const auto fence = fence_now(*s.db);
    const bool dir = GENERATE(false, true);
    const auto store = [&](std::vector<EnumeratedFile> entries, std::span<const AbsentName> removals = {}) {
        REQUIRE(*s.db->apply_enumeration(fence, s.volume, entries, {}, position(fence, "c"), 100, removals) ==
                EnumerationStore::stored);
    };
    // The entry under `z` is stored last, so it holds the highest row of its table.
    store({enumerated("a", "x", 1, 1)});
    store({enumerated(dir ? "z/d" : "z", "f", 2, 1)});
    const auto held = s.db->absent_in_range(s.volume, "z", {}, {}, 10);
    REQUIRE(held.has_value());
    REQUIRE(held->size() == 1);
    const std::string row_of = dir ? "SELECT dir_row FROM dirs WHERE name = 'd'"
                                   : "SELECT path_row FROM paths WHERE name = 'f'";
    const std::string freed = count_of(s, row_of);
    if (dir)
        REQUIRE(s.db->purge_dir(fence, s.volume, held->front().row, false, 10)->done);
    else
        REQUIRE(s.db->remove_path(held->front().row).has_value());
    // Another directory's entry of the same name takes the freed row.
    store({enumerated(dir ? "a/d" : "a", "f", 3, 1)});
    REQUIRE(count_of(s, row_of) == freed);

    store({}, *held);
    CHECK(count_of(s, "SELECT count(*) FROM paths WHERE name = 'f'") == "1");
    CHECK(count_of(s, "SELECT count(*) FROM dirs WHERE doomed = 1") == "0");
}

TEST_CASE("imprint db: held names are dropped at most a batch a write, of one listing or of the volume",
          "[imprint][db][enumeration][notify]") {
    Store s{"yuzu_test_imprint_drop_held_"};
    const auto stale = fence_now(*s.db);
    SettingsChange list;
    list.excluded_dirs = std::vector<std::string>{host_dir("/srv/x")};
    REQUIRE(s.db->update_settings(list).has_value());
    const auto fence = fence_now(*s.db);
    std::vector<EnumeratedFile> entries;
    for (uint8_t i = 1; i <= 5; ++i)
        entries.push_back(enumerated("d", "n" + std::to_string(i), i, 1));
    REQUIRE(*s.db->apply_enumeration(fence, s.volume, entries, {}, position(fence, "c"), 100) ==
            EnumerationStore::stored);
    const auto absent = s.db->absent_in_range(s.volume, "d", {}, {}, 10);
    REQUIRE(absent.has_value());
    REQUIRE(absent->size() == 5);
    const auto hold = [&](int64_t listing, std::span<const AbsentName> names) {
        NotifyWrite write;
        write.hold_for = listing;
        REQUIRE(*s.db->apply_enumeration(fence, s.volume, {}, {}, position(fence, "c"), 100, names, {}, {}, &write) ==
                EnumerationStore::stored);
    };
    hold(0, std::span{*absent}.first(3));
    hold(1, std::span{*absent}.subspan(3));
    const auto held = [&] {
        return count_of(s, "SELECT coalesce(group_concat(listing, ''), '') FROM (SELECT listing FROM held_names "
                           "ORDER BY listing)");
    };
    REQUIRE(held() == "00011");
    CHECK(s.db->drop_held(stale, s.volume, 2)->stale);
    CHECK(held() == "00011");
    const auto drop = [&](std::optional<int64_t> listing) {
        const auto step = s.db->drop_held(fence, s.volume, 2, listing);
        REQUIRE(step.has_value());
        return std::pair<int64_t, bool>{step->removed, step->done};
    };
    CHECK(drop(0) == std::pair<int64_t, bool>{2, false});
    CHECK(drop(0) == std::pair<int64_t, bool>{1, true});
    CHECK(held() == "11");
    CHECK(drop(std::nullopt) == std::pair<int64_t, bool>{2, false}); // a full batch: the next call finds none
    CHECK(drop(std::nullopt) == std::pair<int64_t, bool>{0, true});
    CHECK(held().empty());
}

TEST_CASE("imprint db: a placeholder entry is stored skipped and never costs a digest",
          "[imprint][db][enumeration]") {
    Store s{"yuzu_test_imprint_enum_placeholder_"};
    const auto fence = fence_now(*s.db);
    auto placeholder = enumerated("cloud", "p.docx", 1, 0, 0);
    placeholder.file.incarnation_known = false;
    placeholder.skipped_reason = "placeholder";
    const auto store = [&](const EnumeratedFile& e, int64_t now) {
        REQUIRE(*s.db->apply_enumeration(fence, s.volume, std::vector{e}, {}, position(fence, "c"), now) ==
                EnumerationStore::stored);
    };
    const std::string row = "SELECT hash_state || '/' || hash_reason || '/' || (sha256 IS NOT NULL) || '/' || size "
                            "FROM files";
    store(placeholder, 1);
    CHECK(count_of(s, row) == "skipped/placeholder/0/0");

    // A pending row met as a placeholder reads skipped, with its size and time left alone.
    auto local = enumerated("cloud", "p.docx", 1, 40);
    local.file.incarnation_known = false;
    store(local, 2);
    CHECK(count_of(s, row) == "pending//0/40");
    store(placeholder, 3);
    CHECK(count_of(s, row) == "skipped/placeholder/0/40");

    // The next local sighting re-arms it, even though it reads the same size and time as the row.
    store(local, 4);
    CHECK(count_of(s, row) == "pending//0/40");

    // A row that already holds a digest keeps it: nothing about the file was read.
    {
        auto raw = raw_open(s.db_path());
        raw_exec(raw.get(), "UPDATE files SET hash_state = 'hashed', sha256 = zeroblob(32), hashed_at = 9");
    }
    store(placeholder, 5);
    CHECK(count_of(s, row) == "hashed//1/40");
    CHECK(count_of(s, "SELECT count(*) FROM files") == "1");
}

TEST_CASE("imprint db: a slice into a full store answers no_space and keeps nothing",
          "[imprint][db][enumeration]") {
    Store s{"yuzu_test_imprint_enum_full_"};
    const auto fence = fence_now(*s.db);
    REQUIRE(*s.db->apply_enumeration(fence, s.volume, std::vector{enumerated("d", "a", 1, 1)}, {},
                                     position(fence, "p1"), 10) == EnumerationStore::stored);
    // The page ceiling at the file's own size: the next page the slice needs is refused.
    REQUIRE(s.db->apply_budget(kMiB).has_value());
    std::vector<EnumeratedFile> many;
    for (int i = 0; i < 400; ++i)
        many.push_back(enumerated("big/" + std::string(200, 'x') + std::to_string(i), std::string(240, 'n'),
                                  static_cast<uint8_t>(i % 200 + 10), i + 1));
    const auto r = s.db->apply_enumeration(fence, s.volume, many, {}, position(fence, "p2"), 20);
    REQUIRE(r.has_value());
    CHECK(*r == EnumerationStore::no_space);
    CHECK(count_of(s, "SELECT count(*) FROM paths") == "1");
    CHECK((*s.db->progress(s.volume))->walk_cursor == "p1");
    // The store still answers after the refusal.
    CHECK(s.db->entry_count().has_value());
}

TEST_CASE("imprint db: a slice never takes a volume past the coverage ceiling",
          "[imprint][db][enumeration]") {
    OpenSeams seams;
    seams.max_coverage_rows = 3;
    Store s{"yuzu_test_imprint_enum_cov_", seams};
    const auto fence = fence_now(*s.db);
    std::vector<CoverageNote> notes;
    for (int i = 0; i < 6; ++i)
        notes.push_back({"/vol/a/d" + std::to_string(i), CoverageKind::failed, "entry_unreadable", i + 1});
    REQUIRE(*s.db->apply_enumeration(fence, s.volume, {}, notes, position(fence, "c"), 1) ==
            EnumerationStore::stored);
    // Three scopes kept, the rest said once on the mount.
    CHECK(count_of(s, "SELECT count(*) FROM coverage") == "4");
    CHECK(count_of(s, "SELECT kind || '/' || reason FROM coverage WHERE scope_path = '/vol/a'") ==
          "gap/coverage_full");
    // A scope the table already holds is refreshed in place, ceiling or not.
    notes.assign(1, CoverageNote{"/vol/a/d1", CoverageKind::failed, "entry_unreadable", 99});
    REQUIRE(*s.db->apply_enumeration(fence, s.volume, {}, notes, position(fence, "c"), 2) ==
            EnumerationStore::stored);
    CHECK(count_of(s, "SELECT count(*) FROM coverage") == "4");
    // a per-directory count adds up: 2 from the first slice and 99 from the second
    CHECK(count_of(s, "SELECT entries FROM coverage WHERE scope_path = '/vol/a/d1'") == "101");
}

TEST_CASE("imprint db: a known incarnation replaces an unknown one, and an unknown sighting never "
          "alters a known row",
          "[imprint][db][files]") {
    // Class 3 (R8): the files key is (volume, file id, incarnation, stream), so an upsert alone
    // cannot change a stored row's incarnation.
    Store s{"yuzu_test_imprint_rekey_"};
    const auto a = *s.db->ensure_dir(s.volume, s.root, "a", 1, 5);
    const auto b = *s.db->ensure_dir(s.volume, s.root, "b", 1, 5);
    FileInfo f;
    f.volume_id = s.volume;
    f.file_id[0] = 3;
    f.size = 10;
    f.mtime_ns = 100;

    SECTION("the unknown row takes the incarnation in place and keeps its names") {
        f.incarnation_known = false;
        const auto row = *s.db->put_file(f);
        REQUIRE(s.db->add_path(row, a, "x").has_value());
        REQUIRE(s.db->add_path(row, b, "y").has_value());
        f.incarnation_known = true;
        f.incarnation = 5;
        CHECK(*s.db->put_file(f) == row);
        CHECK(count_of(s, "SELECT count(*) FROM files") == "1");
        CHECK(count_of(s, "SELECT count(*) FROM paths WHERE file_row = " + std::to_string(row)) == "2");
        CHECK(count_of(s, "SELECT incarnation || '/' || incarnation_known FROM files") == "5/1");
    }
    SECTION("an unknown row at the known value only reads known from then on") {
        f.incarnation_known = false;
        f.incarnation = 5;
        const auto row = *s.db->put_file(f);
        f.incarnation_known = true;
        CHECK(*s.db->put_file(f) == row);
        CHECK(count_of(s, "SELECT count(*) || '/' || max(incarnation_known) FROM files") == "1/1");
    }
    SECTION("a known and an unknown row for one file merge into one holding every name") {
        f.incarnation_known = true;
        f.incarnation = 5;
        const auto known_row = *s.db->put_file(f);
        REQUIRE(s.db->add_path(known_row, a, "x").has_value());
        {
            // The API never makes the second row (an unknown sighting is the known row), so the
            // store is given one the way a store that held it first would.
            auto raw = raw_open(s.db_path());
            raw_exec(raw.get(),
                     ("INSERT INTO files(volume_id, file_id, incarnation, incarnation_known, size, "
                      "mtime_ns, hash_state, changed_at) SELECT volume_id, file_id, 0, 0, 10, 100, "
                      "'pending', 1 FROM files WHERE file_row = " + std::to_string(known_row))
                         .c_str());
            raw_exec(raw.get(), ("INSERT INTO paths(file_row, dir_row, name) VALUES (" +
                                 std::to_string(sqlite3_last_insert_rowid(raw.get())) + ", " +
                                 std::to_string(b) + ", 'y')")
                                    .c_str());
        }
        REQUIRE(count_of(s, "SELECT count(*) FROM files") == "2");
        CHECK(*s.db->put_file(f) == known_row);
        CHECK(count_of(s, "SELECT count(*) FROM files") == "1");
        CHECK(count_of(s, "SELECT count(*) FROM paths WHERE file_row = " + std::to_string(known_row)) == "2");
    }
    SECTION("an unknown sighting after a known one changes nothing and adds no row") {
        f.incarnation_known = true;
        f.incarnation = 5;
        const auto known_row = *s.db->put_file(f);
        f.incarnation_known = false;
        f.incarnation = 0;
        CHECK(*s.db->put_file(f) == known_row);
        CHECK(count_of(s, "SELECT count(*) || '/' || incarnation || '/' || incarnation_known FROM files") ==
              "1/5/1");
    }
    SECTION("a different known incarnation of the same file id is its own row") {
        f.incarnation_known = true;
        f.incarnation = 5;
        const auto first = *s.db->put_file(f);
        f.incarnation = 6;
        CHECK(*s.db->put_file(f) != first);
        CHECK(count_of(s, "SELECT count(*) FROM files") == "2");
    }
}

TEST_CASE("imprint db: a name bound to another file leaves no orphan file row",
          "[imprint][db][files]") {
    // Class 4: add_path rebinding a name drops the file it displaced when that file has no name
    // left, and keeps one that has another.
    Store s{"yuzu_test_imprint_rebind_"};
    const auto dir = *s.db->ensure_dir(s.volume, s.root, "d", 1, 5);
    auto file_with_id = [&](std::uint8_t id) {
        FileInfo f;
        f.volume_id = s.volume;
        f.file_id[0] = id;
        f.incarnation_known = true;
        f.incarnation = 1;
        return *s.db->put_file(f);
    };
    const auto first = file_with_id(1);
    const auto second = file_with_id(2);

    SECTION("a file's only name rebound removes its row") {
        REQUIRE(s.db->add_path(first, dir, "n").has_value());
        REQUIRE(s.db->add_path(second, dir, "n").has_value());
        CHECK(count_of(s, "SELECT count(*) FROM files WHERE file_row = " + std::to_string(first)) == "0");
        CHECK(count_of(s, "SELECT file_row FROM paths WHERE name = 'n'") == std::to_string(second));
    }
    SECTION("one of two names rebound keeps the file") {
        REQUIRE(s.db->add_path(first, dir, "n").has_value());
        REQUIRE(s.db->add_path(first, dir, "other").has_value());
        REQUIRE(s.db->add_path(second, dir, "n").has_value());
        CHECK(count_of(s, "SELECT count(*) FROM files WHERE file_row = " + std::to_string(first)) == "1");
        CHECK(count_of(s, "SELECT count(*) FROM paths WHERE file_row = " + std::to_string(first)) == "1");
    }
    SECTION("a name bound again to the same file changes nothing") {
        REQUIRE(s.db->add_path(first, dir, "n").has_value());
        REQUIRE(s.db->add_path(first, dir, "n").has_value());
        CHECK(count_of(s, "SELECT count(*) FROM files") == "2");
        CHECK(count_of(s, "SELECT count(*) FROM paths") == "1");
    }
    SECTION("two names of one file id keep one files row") {
        REQUIRE(s.db->add_path(first, dir, "a").has_value());
        REQUIRE(s.db->add_path(first, dir, "b").has_value());
        CHECK(count_of(s, "SELECT count(*) FROM files WHERE file_row = " + std::to_string(first)) == "1");
        CHECK(count_of(s, "SELECT count(*) FROM paths WHERE file_row = " + std::to_string(first)) == "2");
    }
}

TEST_CASE("imprint db: a hard-linked file has several names and keeps the file until the last",
          "[imprint][db][schema]") {
    Store s{"yuzu_test_imprint_links_"};
    const auto a = *s.db->ensure_dir(s.volume, s.root, "a", 1, 5);
    const auto b = *s.db->ensure_dir(s.volume, s.root, "b", 1, 5);
    FileInfo f;
    f.volume_id = s.volume;
    f.file_id[0] = 7;
    f.incarnation_known = true;
    f.incarnation = 3;
    const auto file = s.db->put_file(f);
    REQUIRE(file.has_value());
    const auto first = s.db->add_path(*file, a, "x.bin");
    const auto second = s.db->add_path(*file, b, "link.bin");
    REQUIRE(first.has_value());
    REQUIRE(second.has_value());
    CHECK(count_of(s, "SELECT count(*) FROM paths") == "2");
    CHECK(count_of(s, "SELECT count(*) FROM files") == "1");

    REQUIRE(s.db->remove_path(*first).has_value());
    CHECK(count_of(s, "SELECT count(*) FROM paths") == "1");
    CHECK(count_of(s, "SELECT count(*) FROM files") == "1"); // the other name keeps the file
    REQUIRE(s.db->remove_path(*second).has_value());
    CHECK(count_of(s, "SELECT count(*) FROM files") == "0");
    CHECK(s.db->remove_path(*second).has_value()); // a name that is already gone is not an error
}

TEST_CASE("imprint db: a named stream is its own row beside the default stream of the same file id",
          "[imprint][db][schema]") {
    Store s{"yuzu_test_imprint_streams_"};
    FileInfo f;
    f.volume_id = s.volume;
    f.file_id[0] = 9;
    f.incarnation_known = true;
    const auto data = s.db->put_file(f);
    f.stream = "Zone.Identifier";
    const auto named = s.db->put_file(f);
    REQUIRE(data.has_value());
    REQUIRE(named.has_value());
    CHECK(*data != *named);
    CHECK(count_of(s, "SELECT count(*) FROM files WHERE hex(file_id) LIKE '09%'") == "2");
    CHECK(count_of(s, "SELECT stream FROM files WHERE file_row = " + std::to_string(*named)) ==
          "Zone.Identifier");
}

TEST_CASE("imprint db: the store is opened with incremental auto_vacuum, a capped log and memory "
          "temp storage",
          "[imprint][db][budget]") {
    Store s{"yuzu_test_imprint_pragmas_"};
    CHECK(*s.db->pragma_value("auto_vacuum") == 2); // INCREMENTAL
    CHECK(*s.db->pragma_value("journal_size_limit") == kWalAllowanceBytes);
    CHECK(*s.db->pragma_value("temp_store") == 2); // MEMORY
    CHECK(*s.db->pragma_value("foreign_keys") == 1);
    CHECK_FALSE(s.db->pragma_value("page_count; DROP TABLE config").has_value());
    // The list is the pragmas a caller asks for: another lower-case name is refused, read or not.
    CHECK_FALSE(s.db->pragma_value("writable_schema").has_value());
    CHECK_FALSE(s.db->pragma_value("journal_mode").has_value());
    CHECK_FALSE(s.db->pragma_value("").has_value());
}

TEST_CASE("imprint db: a file row holds no lead until one is stored, and a lead has its own partial index",
          "[imprint][db][schema]") {
    Store s{"yuzu_test_imprint_lead_schema_"};
    FileInfo f;
    f.volume_id = s.volume;
    f.file_id = {1};
    f.size = 3;
    f.mtime_ns = 1;
    f.changed_at = 1;
    const auto row = s.db->put_file(f);
    REQUIRE(row.has_value());
    CHECK(count_of(s, "SELECT count(*) FROM files WHERE file_row = " + std::to_string(*row) +
                          " AND lead_sha256 IS NULL") == "1");
    CHECK(count_of(s, "SELECT sql FROM sqlite_master WHERE name = 'files_pending_by_lead'")
              .find("lead_sha256 IS NOT NULL AND hash_state = 'pending'") != std::string::npos);
}

TEST_CASE("imprint db: the schema refuses a flag, a size or a counter outside its range",
          "[imprint][db][schema]") {
    Store s{"yuzu_test_imprint_checks_"};
    auto raw = raw_open(s.db_path());
    raw_exec(raw.get(), "PRAGMA foreign_keys=ON");
    const std::string v = std::to_string(s.volume);
    const auto file_row = [&](const std::string& known, const std::string& size) {
        return "INSERT INTO files(volume_id, file_id, incarnation, incarnation_known, size, mtime_ns, "
               "hash_state, changed_at) VALUES (" + v + ", zeroblob(16), 1, " + known + ", " + size +
               ", 1, 'pending', 1)";
    };
    const auto coverage_row = [&](const std::string& entries, const std::string& pass) {
        return "INSERT INTO coverage(volume_id, scope_path, kind, reason, entries, recorded_at, pass) "
               "VALUES (" + v + ", '/x', 'gap', 'r', " + entries + ", 1, " + pass + ")";
    };
    const auto progress_row = [&](const std::string& stalls, const std::string& pass,
                                  const std::string& idle) {
        return "INSERT INTO baseline_progress(volume_id, phase, walk_cursor, policy, stalls, pass, "
               "idle_slices, updated_at) VALUES (" + v + ", 'enumerating', '', '', " + stalls + ", " +
               pass + ", " + idle + ", 1)";
    };
    const auto refused = [&](const std::string& sql) {
        char* message = nullptr;
        const int rc = sqlite3_exec(raw.get(), sql.c_str(), nullptr, nullptr, &message);
        sqlite3_free(message);
        return rc == SQLITE_CONSTRAINT;
    };
    const std::vector<std::pair<std::string, std::string>> bad{
        {"tag_capable 2", "UPDATE volumes SET tag_capable = 2"},
        {"tag_writes -1", "UPDATE volumes SET tag_writes = -1"},
        {"tag_hits -1", "UPDATE volumes SET tag_hits = -1"},
        {"tag_misses -1", "UPDATE volumes SET tag_misses = -1"},
        {"tag_refusals -1", "UPDATE volumes SET tag_refusals = -1"},
        {"lead of 31 bytes", "INSERT INTO files(volume_id, file_id, incarnation, incarnation_known, size, mtime_ns, "
                             "hash_state, changed_at, lead_sha256) VALUES (" + v +
                                 ", zeroblob(16), 1, 0, 0, 1, 'pending', 1, zeroblob(31))"},
        {"identity_established -1", "UPDATE volumes SET identity_established = -1"},
        {"notify_position_set 2", "UPDATE volumes SET notify_position_set = 2"},
        {"coverage_generation -1", "UPDATE volumes SET coverage_generation = -1"},
        {"state 'partial'", "UPDATE volumes SET state = 'partial'"},
        {"depth -1", "UPDATE dirs SET depth = -1"},
        {"doomed 2", "UPDATE dirs SET doomed = 2"},
        {"incarnation_known 2", file_row("2", "1")},
        {"size -1", file_row("1", "-1")},
        {"entries -1", coverage_row("-1", "0")},
        {"coverage pass -1", coverage_row("0", "-1")},
        {"stalls -1", progress_row("-1", "1", "0")},
        {"progress pass 0", progress_row("0", "0", "0")},
        {"idle_slices -1", progress_row("0", "1", "-1")},
    };
    for (const auto& [what, sql] : bad) {
        INFO("value=" << what);
        CHECK(refused(sql));
    }
    // The same statements with a value in range are stored.
    raw_exec(raw.get(), "UPDATE volumes SET tag_capable = 1, identity_established = 1, "
                        "notify_position_set = 1, coverage_generation = 0");
    raw_exec(raw.get(), file_row("0", "0").c_str());
    raw_exec(raw.get(), coverage_row("0", "0").c_str());
    raw_exec(raw.get(), progress_row("0", "1", "0").c_str());
    CHECK(count_of(s, "SELECT count(*) FROM files") == "1");
    CHECK(count_of(s, "SELECT count(*) FROM coverage") == "1");
    CHECK(count_of(s, "SELECT count(*) FROM baseline_progress") == "1");
}

TEST_CASE("imprint db: a store that is not in WAL mode refuses the open", "[imprint][db][open]") {
    CHECK_FALSE(wal_mode_refusal("wal").has_value());
    for (const char* mode : {"delete", "memory", "truncate", "off", "WAL", ""}) {
        INFO("answered=" << mode);
        const auto refusal = wal_mode_refusal(mode);
        REQUIRE(refusal.has_value());
        CHECK(refusal->find("not opened") != std::string::npos);
        CHECK(refusal->find("WAL mode") != std::string::npos);
    }
    CHECK(wal_mode_refusal("delete")->find("'delete'") != std::string::npos); // the answer is named
    // The real open reads the answer: a store opened in a directory that supports WAL is in it.
    Store s{"yuzu_test_imprint_walmode_"};
    CHECK(count_of(s, "PRAGMA journal_mode") == "wal");
}

TEST_CASE("imprint db: the page ceiling follows the budget and never drops below the file",
          "[imprint][db][budget]") {
    Store s{"yuzu_test_imprint_ceiling_"};
    const int64_t page_size = *s.db->pragma_value("page_size");
    const auto limit = s.db->apply_budget(128 * kMiB);
    REQUIRE(limit.has_value());
    CHECK(*limit == hard_ceiling_pages(128 * kMiB, page_size));
    CHECK(*s.db->pragma_value("max_page_count") == *limit);

    // A budget that cannot hold what the file already holds is clamped to the file: the reduction
    // is pending until trim brings the file down.
    const auto tiny = s.db->apply_budget(kMiB);
    REQUIRE(tiny.has_value());
    CHECK(*tiny == s.db->storage_bytes().page_count);
}

TEST_CASE("imprint db: the largest budget an operator can state is applied, never wrapped",
          "[imprint][db][budget]") {
    // The budget is a 64-bit byte count; `PRAGMA max_page_count` takes SQLite's own maximum. The
    // limit read back is above the default's and the store keeps admitting.
    Store s{"yuzu_test_imprint_maxbudget_"};
    const int64_t page_size = *s.db->pragma_value("page_size");
    constexpr int64_t kMax = std::numeric_limits<int64_t>::max();
    const auto limit = s.db->apply_budget(kMax);
    REQUIRE(limit.has_value());
    CHECK(*limit > hard_ceiling_pages(kDefaultBudgetBytes, page_size));
    CHECK(*limit == *s.db->pragma_value("max_page_count"));
    Settings settings;
    settings.budget_bytes = kMax;
    CHECK(s.db->indexing_state_now(settings, 100 * kGiB) == IndexingState::active);
    REQUIRE(s.db->update_settings(change_to(settings)).has_value());
    CHECK(*s.db->admit(fence_now(*s.db), s.volume, 100 * kGiB, 1) == IndexingState::active);
}

TEST_CASE("imprint db: byte accounting reads used pages plus the log, and a failed read is not zero",
          "[imprint][db][budget]") {
    Store s{"yuzu_test_imprint_bytes_"};
    const auto b = s.db->storage_bytes();
    REQUIRE(b.ok);
    CHECK(b.page_size == *s.db->pragma_value("page_size"));
    CHECK(b.page_count == *s.db->pragma_value("page_count"));
    CHECK(b.used_pages() == b.page_count - b.freelist_count);
    CHECK(b.physical_bytes() == b.page_count * b.page_size + b.wal_bytes);

    // The log is counted: a store that has written has a -wal file beside it.
    FileInfo f;
    f.volume_id = s.volume;
    REQUIRE(s.db->put_file(f).has_value());
    const auto written = s.db->storage_bytes();
    REQUIRE(written.ok);
    CHECK(written.wal_bytes > 0);

    // A log size that cannot be read leaves the measurement failed: ok=false, never an empty store.
    ScratchDir dir{"yuzu_test_imprint_bytes_fail_"};
    OpenSeams seams;
    seams.wal_bytes = [](const fs::path&) { return std::optional<int64_t>{}; };
    auto db = ImprintDb::open(dir.path / "imprint.db", seams);
    REQUIRE(db.has_value());
    const auto failed = (*db)->storage_bytes();
    CHECK_FALSE(failed.ok);
    CHECK(failed.physical_bytes() == 0);
    CHECK(indexing_state({.enabled = true, .bytes = failed}) == IndexingState::measurement_failed);
}

TEST_CASE("imprint db: admission refuses at the admission target and the volume reads capped",
          "[imprint][db][budget]") {
    Store s{"yuzu_test_imprint_admit_"};
    Settings settings;
    settings.budget_bytes = kMinBudgetBytes; // the smallest workable store: 16 MiB admission target
    settings.free_disk_floor_bytes = kGiB;
    const int64_t plenty = 100 * kGiB;
    REQUIRE(s.db->update_settings(change_to(settings)).has_value());
    REQUIRE(s.db->apply_budget(settings.budget_bytes).has_value());
    const auto fence = fence_now(*s.db);

    CHECK(*s.db->admit(fence, s.volume, plenty, 10) == IndexingState::active);
    CHECK(s.db->volume(s.volume)->state == VolumeState::building);

    // 40 directories x 100 names of 3000 bytes: past the 4096-page admission target.
    fill(s, 40, 100, 3000);
    const auto bytes = s.db->storage_bytes();
    REQUIRE(bytes.ok);
    REQUIRE(bytes.used_pages() >= admission_target_pages(settings.budget_bytes, bytes.page_size));
    REQUIRE(bytes.page_count <= hard_ceiling_pages(settings.budget_bytes, bytes.page_size));

    CHECK(*s.db->admit(fence, s.volume, plenty, 20) == IndexingState::capped);
    CHECK(s.db->volume(s.volume)->state == VolumeState::capped);

    // Maintenance writes still succeed in the headroom: a coverage row and a directory.
    CHECK(s.db->record_coverage(s.volume, "/vol/a/d0", CoverageKind::unadmitted, "cap", 0, 21).has_value());
    CHECK(s.db->ensure_dir(s.volume, s.root, "extra", 1, 5000).has_value());
}

TEST_CASE("imprint db: admission reading active again settles every volume the cap held from its own facts",
          "[imprint][db][budget][verdict]") {
    Store s{"yuzu_test_imprint_admit_settle_"};
    const auto other = *s.db->upsert_volume("vol-b", "/vol/b", "ext4", false, 2);
    REQUIRE(s.db->update_settings(SettingsChange{}).has_value());
    const auto fence = fence_now(*s.db);
    for (const auto id : {s.volume, other}) {
        auto done = position(fence, "c");
        done.phase = BaselinePhase::enumerated;
        done.pass = 2;
        REQUIRE(*s.db->apply_enumeration(fence, id, {}, {}, done, 10) == EnumerationStore::stored);
    }
    REQUIRE(s.db->record_coverage(other, "/vol/b/d", CoverageKind::evicted, "", 4, 11, 2).has_value());
    for (const auto id : {s.volume, other})
        REQUIRE(s.db->set_volume_state(id, VolumeState::capped, 12).has_value());
    // The store is far under its budget: admission is active again, and each volume reads what its facts say.
    CHECK(*s.db->admit(fence, s.volume, 100 * kGiB, 20) == IndexingState::active);
    CHECK(s.db->volume(s.volume)->state == VolumeState::current);
    CHECK(s.db->volume(other)->state == VolumeState::reconciling); // its evicted directory is still out of the index
}

TEST_CASE("imprint db: a volume that lost rows to the cap leaves current at once and returns only after a later pass",
          "[imprint][db][budget][verdict]") {
    Store s{"yuzu_test_imprint_evict_state_"};
    const auto other = *s.db->upsert_volume("vol-b", "/vol/b", "ext4", false, 2);
    REQUIRE(s.db->update_settings(SettingsChange{}).has_value());
    const auto fence = fence_now(*s.db);
    fill(s, 1, 3, 20, 1000);
    const auto pass_ends = [&](int64_t id, int64_t pass, int64_t now) {
        auto done = position(fence, "c");
        done.phase = BaselinePhase::enumerated;
        done.pass = pass;
        REQUIRE(*s.db->apply_enumeration(fence, id, {}, {}, done, now) == EnumerationStore::stored);
    };
    pass_ends(s.volume, 2, 10);
    pass_ends(other, 2, 10);
    REQUIRE(s.db->volume(s.volume)->state == VolumeState::current);
    REQUIRE(s.db->volume(other)->state == VolumeState::current);

    // The budget evicts a directory of one volume while the other is the one that asked.
    REQUIRE(s.db->evict_coldest(s.volume, 100, 20)->evicted);
    CHECK(s.db->volume(s.volume)->state == VolumeState::capped);
    CHECK(s.db->volume(other)->state == VolumeState::current);
    CHECK(s.db->coverage(s.volume)->front().pass == 2); // stamped with the pass that was the volume's current one

    // The cap lifts: the evicted scope still keeps the volume out of current, and the other is untouched.
    CHECK(*s.db->admit(fence, other, 100 * kGiB, 30) == IndexingState::active);
    CHECK(s.db->volume(s.volume)->state == VolumeState::reconciling);
    CHECK(s.db->volume(other)->state == VolumeState::current);

    // A later pass walks it again, and it ends clean with the evicted row retired.
    REQUIRE(*s.db->begin_pass(fence, s.volume, "ident", 40) == FencedWrite::stored);
    CHECK(s.db->volume(s.volume)->state == VolumeState::reconciling);
    pass_ends(s.volume, 3, 41);
    CHECK(s.db->coverage(s.volume)->empty());
    CHECK(s.db->volume(s.volume)->state == VolumeState::current);
}

TEST_CASE("imprint db: the free-disk floor pauses admission and sets no volume state",
          "[imprint][db][budget]") {
    Store s{"yuzu_test_imprint_floor_"};
    Settings settings;
    settings.budget_bytes = kMinBudgetBytes;
    REQUIRE(s.db->update_settings(change_to(settings)).has_value());
    REQUIRE(s.db->apply_budget(settings.budget_bytes).has_value());
    const auto fence = fence_now(*s.db);
    CHECK(*s.db->admit(fence, s.volume, settings.free_disk_floor_bytes - 1, 10) ==
          IndexingState::paused_low_disk);
    CHECK(*s.db->admit(fence, s.volume, std::nullopt, 10) == IndexingState::paused_low_disk);
    CHECK(s.db->volume(s.volume)->state == VolumeState::building);
    settings.budget_bytes = kMinBudgetBytes - 1;
    REQUIRE(s.db->update_settings(change_to(settings)).has_value());
    // A step that read the settings before the change is stale; the next step reads them afresh.
    CHECK_FALSE(s.db->admit(fence, s.volume, 100 * kGiB, 10)->has_value());
    CHECK(*s.db->admit(fence_now(*s.db), s.volume, 100 * kGiB, 10) ==
          IndexingState::disabled_budget_too_small);
    CHECK_FALSE(s.db->admit(fence_now(*s.db), 12345, 100 * kGiB, 10).has_value()); // no such volume
}

TEST_CASE("imprint db: a setting changed and changed back still stales a fenced write",
          "[imprint][db][fence]") {
    Store s{"yuzu_test_imprint_aba_"};
    Settings settings;
    settings.budget_bytes = kMinBudgetBytes;
    REQUIRE(s.db->update_settings(change_to(settings)).has_value());
    const auto fence = fence_now(*s.db);
    settings.budget_bytes = kMinBudgetBytes * 2;
    REQUIRE(s.db->update_settings(change_to(settings)).has_value());
    settings.budget_bytes = kMinBudgetBytes;
    REQUIRE(s.db->update_settings(change_to(settings)).has_value());
    CHECK(*s.db->begin_pass(fence, s.volume, "", 5) == FencedWrite::stale);
    CHECK(*s.db->begin_pass(fence_now(*s.db), s.volume, "", 5) == FencedWrite::stored);
}

TEST_CASE("imprint db: admission reads the settings stored now and writes nothing once the fence is stale",
          "[imprint][db][budget][fence]") {
    Store s{"yuzu_test_imprint_admit_now_"};
    SettingsChange budget;
    budget.budget_bytes = kMinBudgetBytes;
    budget.free_disk_floor_bytes = 0;
    REQUIRE(s.db->update_settings(budget).has_value());
    REQUIRE(s.db->apply_budget(kMinBudgetBytes).has_value());
    const auto fence = fence_now(*s.db);
    fill(s, 40, 100, 3000); // past the admission target: the store would read capped
    const auto before = s.db->volume(s.volume);
    REQUIRE(before.has_value());
    REQUIRE(before->state == VolumeState::building);

    SECTION("the switch was turned off between the snapshot and the call") {
        SettingsChange off;
        off.enabled = false;
        REQUIRE(s.db->update_settings(off).has_value());
        const auto answer = s.db->admit(fence, s.volume, 100 * kGiB, 50);
        REQUIRE(answer.has_value());
        CHECK_FALSE(answer->has_value());
    }
    SECTION("the excluded list changed between the snapshot and the call") {
        SettingsChange list;
        list.excluded_dirs = std::vector<std::string>{host_dir("/srv/x")};
        REQUIRE(s.db->update_settings(list).has_value());
        const auto answer = s.db->admit(fence, s.volume, 100 * kGiB, 50);
        REQUIRE(answer.has_value());
        CHECK_FALSE(answer->has_value());
    }
    // Either way the volume is exactly as it was: no state and no stamp was written.
    CHECK(s.db->volume(s.volume)->state == VolumeState::building);
    CHECK(s.db->volume(s.volume)->state_changed_at == before->state_changed_at);
}

namespace {

std::string scope_of(const char* name) { return std::string{"/vol/a/"} + name; }

std::string explain(const Store& s, const char* sql) {
    auto raw = raw_open(s.db_path());
    sqlite3_stmt* stmt = nullptr;
    const std::string text = std::string{"EXPLAIN QUERY PLAN "} + sql;
    REQUIRE(sqlite3_prepare_v2(raw.get(), text.c_str(), -1, &stmt, nullptr) == SQLITE_OK);
    std::string plan;
    while (sqlite3_step(stmt) == SQLITE_ROW)
        plan += reinterpret_cast<const char*>(sqlite3_column_text(stmt, 3)) + std::string{"\n"};
    sqlite3_finalize(stmt);
    return plan;
}

} // namespace

TEST_CASE("imprint db: eviction removes the coldest directory first and writes one evicted row",
          "[imprint][db][eviction]") {
    Store s{"yuzu_test_imprint_evict_"};
    fill(s, 4, 3, 20, 1000); // d0 is the coldest (newest_change_at 1000), d3 the warmest
    const auto first = s.db->evict_coldest(s.volume, 100, 50);
    REQUIRE(first.has_value());
    CHECK(first->evicted);
    CHECK(first->scope == scope_of("d0"));
    CHECK(first->entries == 3);
    CHECK(count_of(s, "SELECT count(*) FROM paths WHERE dir_row = (SELECT dir_row FROM dirs WHERE name='d0')") == "0");
    CHECK(count_of(s, "SELECT count(*) FROM paths") == "9"); // d1..d3 untouched
    CHECK(count_of(s, "SELECT count(*) FROM files") == "9"); // d0's files went with their last name

    const auto cov = s.db->coverage(s.volume);
    REQUIRE(cov.has_value());
    REQUIRE(cov->size() == 1);
    CHECK((*cov)[0].scope_path == scope_of("d0"));
    CHECK((*cov)[0].kind == "evicted");
    CHECK((*cov)[0].entries == 3);

    // The next batch takes the next directory: d0 holds nothing now.
    const auto second = s.db->evict_coldest(s.volume, 100, 51);
    CHECK(second->scope == scope_of("d1"));
    CHECK(second->entries == 3);
}

TEST_CASE("imprint db: eviction ties are broken by directory row, and a batch is bounded",
          "[imprint][db][eviction]") {
    Store s{"yuzu_test_imprint_evict_ties_"};
    fill(s, 3, 5, 20, 1000);
    {
        auto raw = raw_open(s.db_path());
        raw_exec(raw.get(), "UPDATE dirs SET newest_change_at = 7 WHERE name IN ('d1', 'd2')");
        raw_exec(raw.get(), "UPDATE dirs SET newest_change_at = 99 WHERE name = 'd0'");
    }
    // d1 and d2 tie on time; d1 has the lower row.
    const auto a = s.db->evict_coldest(s.volume, 2, 50);
    CHECK(a->scope == scope_of("d1"));
    CHECK(a->entries == 2); // bounded: five names, two per batch
    const auto b = s.db->evict_coldest(s.volume, 2, 51);
    CHECK(b->scope == scope_of("d1")); // the remainder of the same directory first
    const auto c = s.db->evict_coldest(s.volume, 2, 52);
    CHECK(c->scope == scope_of("d1"));
    CHECK(c->entries == 1);
    CHECK(s.db->evict_coldest(s.volume, 2, 53)->scope == scope_of("d2"));

    // One coverage row per directory; its entries count grows with each batch.
    const auto cov = s.db->coverage(s.volume);
    REQUIRE(cov->size() == 2);
    CHECK((*cov)[0].scope_path == scope_of("d1"));
    CHECK((*cov)[0].entries == 5);
    CHECK((*cov)[0].recorded_at == 52);
}

TEST_CASE("imprint db: evicting one directory keeps a hard-linked file named elsewhere",
          "[imprint][db][eviction]") {
    Store s{"yuzu_test_imprint_evict_links_"};
    const auto cold = *s.db->ensure_dir(s.volume, s.root, "cold", 1, 10);
    const auto warm = *s.db->ensure_dir(s.volume, s.root, "warm", 1, 20);
    FileInfo f;
    f.volume_id = s.volume;
    f.file_id[0] = 5;
    f.incarnation_known = true;
    const auto file = *s.db->put_file(f);
    REQUIRE(s.db->add_path(file, cold, "a").has_value());
    REQUIRE(s.db->add_path(file, warm, "b").has_value());

    const auto r = s.db->evict_coldest(s.volume, 10, 1);
    CHECK(r->scope == scope_of("cold"));
    CHECK(count_of(s, "SELECT count(*) FROM files") == "1");
    CHECK(count_of(s, "SELECT name FROM paths") == "b");
    CHECK_FALSE(s.db->evict_coldest(s.volume, 10, 2)->scope.empty()); // warm now
    CHECK(count_of(s, "SELECT count(*) FROM files") == "0");
    const auto none = s.db->evict_coldest(s.volume, 10, 3);
    REQUIRE(none.has_value());
    CHECK_FALSE(none->evicted);
}

TEST_CASE("imprint db: a name directly in a volume root is never evicted and no row names the volume",
          "[imprint][db][eviction]") {
    // ADR-3019 D8 item 3: a volume root is never named by a coverage row. The root directory row is
    // the coldest by time here, so a selection that did not exclude it would evict its names under
    // a row naming the mount path.
    Store s{"yuzu_test_imprint_root_names_"};
    for (int i = 0; i < 2; ++i) {
        FileInfo f;
        f.volume_id = s.volume;
        f.file_id[0] = static_cast<std::uint8_t>(0x90 + i);
        f.incarnation_known = true;
        REQUIRE(s.db->add_path(*s.db->put_file(f), s.root, "rootfile" + std::to_string(i)).has_value());
    }
    const auto sub = *s.db->ensure_dir(s.volume, s.root, "sub", 1, 50);
    FileInfo g;
    g.volume_id = s.volume;
    g.file_id[0] = 0xA0;
    g.incarnation_known = true;
    REQUIRE(s.db->add_path(*s.db->put_file(g), sub, "inside").has_value());

    const auto first = s.db->evict_coldest(s.volume, 100, 1);
    REQUIRE(first.has_value());
    CHECK(first->evicted);
    CHECK(first->scope == scope_of("sub")); // the directory below the root goes first
    const auto second = s.db->evict_coldest(s.volume, 100, 2);
    REQUIRE(second.has_value());
    CHECK_FALSE(second->evicted); // only the root's own names are left, and they stay
    CHECK_FALSE(second->blocked);
    CHECK(count_of(s, "SELECT count(*) FROM paths WHERE dir_row = " + std::to_string(s.root)) == "2");

    const auto cov = s.db->coverage(s.volume);
    REQUIRE(cov.has_value());
    REQUIRE(cov->size() == 1);
    CHECK((*cov)[0].scope_path == scope_of("sub"));
    CHECK((*cov)[0].scope_path != "/vol/a");

    // A store over its budget with nothing but root names reads stuck: it keeps what it holds.
    Settings tiny;
    tiny.budget_bytes = 1;
    REQUIRE(s.db->update_settings(change_to(tiny)).has_value());
    const auto step = s.db->enforce_budget(100, 100, 3);
    REQUIRE(step.has_value());
    CHECK(step->pending);
    CHECK(step->stuck);
    CHECK(count_of(s, "SELECT count(*) FROM paths") == "2");
    CHECK(s.db->coverage(s.volume)->size() == 1);
}

TEST_CASE("imprint db: the eviction selections use no temporary b-tree", "[imprint][db][eviction]") {
    // temp_store=MEMORY keeps a temp structure off the disk; the statements are also written to
    // need none, so temporary space is zero by construction. The plan is the proof.
    Store s{"yuzu_test_imprint_plan_"};
    fill(s, 3, 2, 20);
    for (const char* sql : {kColdestDirSql, kEvictBatchSql, kCoalesceEvictedSql, kCoalesceNameCountSql}) {
        std::string text = sql;
        for (const char* param : {"?1", "?2"}) {
            const auto at = text.find(param);
            if (at != std::string::npos)
                text.replace(at, 2, "1");
        }
        const auto plan = explain(s, text.c_str());
        INFO(sql << "\n" << plan);
        CHECK(plan.find("TEMP B-TREE") == std::string::npos);
        CHECK(plan.find("SEARCH") != std::string::npos);
    }
}

TEST_CASE("imprint db: pending files are read smallest first and resume after the last one read",
          "[imprint][db][digest]") {
    Store s{"yuzu_test_imprint_pending_"};
    const auto fence = fence_now(*s.db);
    // Sizes 5, 5 (a tie broken by row), 3, 9, 0, and one file with two names; a hashed and a skipped
    // row are not offered.
    std::vector<EnumeratedFile> entries{enumerated("d", "five-a", 1, 5), enumerated("d", "five-b", 2, 5),
                                        enumerated("d", "three", 3, 3),  enumerated("e", "nine", 4, 9),
                                        enumerated("e", "empty", 5, 0),  enumerated("d", "link-1", 6, 7),
                                        enumerated("e", "link-2", 6, 7), enumerated("d", "done", 7, 1),
                                        enumerated("d", "link", 8, 2)};
    REQUIRE(*s.db->apply_enumeration(fence, s.volume, entries, {}, position(fence, "c"), 1) ==
            EnumerationStore::stored);
    {
        auto raw = raw_open(s.db_path());
        raw_exec(raw.get(), "UPDATE files SET hash_state = 'hashed', sha256 = zeroblob(32) WHERE size = 1");
        raw_exec(raw.get(), "UPDATE files SET hash_state = 'skipped', hash_reason = 'link' WHERE size = 2");
    }
    const auto names = [](const std::vector<PendingFile>& v) {
        std::string out;
        for (const auto& f : v)
            out += (out.empty() ? "" : ",") + std::to_string(f.size) + ":" + f.path.substr(f.path.rfind('/') + 1);
        return out;
    };
    const auto all = *s.db->pending_batch(-1, 0, 100);
    CHECK(names(all) == "0:empty,3:three,5:five-a,5:five-b,7:link-1,9:nine");
    CHECK(all[2].path == "/vol/a/d/five-a");
    CHECK(all[0].incarnation_known);
    CHECK(all[0].volume_id == s.volume);
    CHECK(all[2].mtime_ns == 5000);

    // Resume after each file in turn: the ties on size come back in row order, none twice or lost.
    std::string seen;
    int64_t size = -1;
    int64_t row = 0;
    for (int guard = 0; guard < 10; ++guard) {
        const auto page = *s.db->pending_batch(size, row, 2);
        if (page.empty())
            break;
        seen += (seen.empty() ? "" : ",") + names(page);
        size = page.back().size;
        row = page.back().file_row;
    }
    CHECK(seen == names(all));
    CHECK(s.db->pending_batch(9, all.back().file_row, 5)->empty());
}

TEST_CASE("imprint db: the pending files of named sizes and rows are read by index and resume after a position",
          "[imprint][db][digest]") {
    Store s{"yuzu_test_imprint_pending_sizes_"};
    const auto fence = fence_now(*s.db);
    std::vector<EnumeratedFile> entries{enumerated("d", "five-a", 1, 5), enumerated("d", "five-b", 2, 5),
                                        enumerated("d", "three", 3, 3),  enumerated("e", "nine", 4, 9),
                                        enumerated("e", "hashed", 5, 5)};
    REQUIRE(*s.db->apply_enumeration(fence, s.volume, entries, {}, position(fence, "c"), 1) ==
            EnumerationStore::stored);
    {
        auto raw = raw_open(s.db_path());
        raw_exec(raw.get(), "UPDATE files SET hash_state = 'hashed', sha256 = zeroblob(32) WHERE file_id = (SELECT file_id FROM files ORDER BY file_row DESC LIMIT 1)");
    }
    const auto names = [](const std::vector<PendingFile>& v) {
        std::string out;
        for (const auto& f : v)
            out += (out.empty() ? "" : ",") + std::to_string(f.size) + ":" + f.path.substr(f.path.rfind('/') + 1);
        return out;
    };
    // The sizes may be named in any order and twice; a size with nothing pending adds nothing, and the hashed
    // file of size 5 is not offered.
    const std::vector<int64_t> sizes{9, 5, 5, 4};
    const auto all = *s.db->pending_of_sizes(sizes, -1, 0, 100);
    CHECK(names(all) == "5:five-a,5:five-b,9:nine");
    CHECK(all[0].path == "/vol/a/d/five-a");
    // The limit holds, and the position resumes inside a size and across sizes without losing or repeating one.
    CHECK(names(*s.db->pending_of_sizes(sizes, -1, 0, 1)) == "5:five-a");
    CHECK(names(*s.db->pending_of_sizes(sizes, 5, all[0].file_row, 100)) == "5:five-b,9:nine");
    CHECK(names(*s.db->pending_of_sizes(sizes, 5, all[1].file_row, 100)) == "9:nine");
    CHECK(s.db->pending_of_sizes(sizes, 9, all[2].file_row, 100)->empty());
    CHECK(s.db->pending_of_sizes({}, -1, 0, 100)->empty());
    // By row: in the order asked, a row that is gone or does not read pending is left out.
    const std::vector<int64_t> rows{all[2].file_row, 99999, all[0].file_row};
    CHECK(names(*s.db->pending_of_rows(rows)) == "9:nine,5:five-a");
    CHECK(s.db->pending_of_rows({})->empty());
    {
        auto raw = raw_open(s.db_path());
        raw_exec(raw.get(), ("UPDATE files SET hash_state = 'skipped', hash_reason = 'link' WHERE file_row = " + std::to_string(all[0].file_row)).c_str());
    }
    CHECK(names(*s.db->pending_of_rows(rows)) == "9:nine");
    // A pending row with no name is passed over, as in the batch.
    {
        auto raw = raw_open(s.db_path());
        raw_exec(raw.get(), "DELETE FROM paths");
    }
    CHECK(s.db->pending_of_sizes(sizes, -1, 0, 100)->empty());
    CHECK(s.db->pending_of_rows(rows)->empty());
}

TEST_CASE("imprint db: the files a lookup's digests lead to are read in row order on their own cursor",
          "[imprint][db][digest][tag]") {
    Store s{"yuzu_test_imprint_pending_leads_"};
    const auto fence = fence_now(*s.db);
    const auto digest = [](std::uint8_t byte) {
        Sha256Digest d{};
        d.fill(byte);
        return d;
    };
    const auto lead_entry = [&](std::string name, std::uint8_t id, int64_t size, std::optional<std::uint8_t> lead) {
        auto e = enumerated("d", std::move(name), id, size);
        if (lead) {
            e.file.lead = digest(*lead);
        }
        return e;
    };
    // The sizes fall and then rise along the row order, and one pending file has a smaller size and no lead.
    std::vector<EnumeratedFile> entries{lead_entry("a9", 1, 9, 0xA1), lead_entry("b4", 2, 4, 0xA1),
                                        lead_entry("c6", 3, 6, 0xB2), lead_entry("d3", 4, 3, std::nullopt),
                                        lead_entry("e8", 5, 8, 0xC3), lead_entry("f5", 6, 5, 0xA1)};
    REQUIRE(*s.db->apply_enumeration(fence, s.volume, entries, {}, position(fence, "c"), 1) ==
            EnumerationStore::stored);
    {
        auto raw = raw_open(s.db_path()); // the file of size 5 has been hashed since it was seen
        raw_exec(raw.get(), "UPDATE files SET hash_state = 'hashed', sha256 = zeroblob(32) WHERE size = 5");
    }
    const auto names = [](const std::vector<PendingFile>& v) {
        std::string out;
        for (const auto& f : v)
            out += (out.empty() ? "" : ",") + f.path.substr(f.path.rfind('/') + 1);
        return out;
    };
    const std::vector<Sha256Digest> asked{digest(0xB2), digest(0xA1), digest(0xA1)}; // any order, one twice
    CHECK(names(*s.db->pending_of_leads(asked, 0, 100)) == "a9,b4,c6");

    // With a cap of one, successive calls on the cursor return every row once, in row order.
    std::string seen;
    int64_t cursor = 0;
    for (int call = 0; call < 5; ++call) {
        const auto page = *s.db->pending_of_leads(asked, cursor, 1);
        if (page.empty())
            break;
        REQUIRE(page.size() == 1);
        REQUIRE(page[0].file_row > cursor);
        cursor = page[0].file_row;
        seen += (seen.empty() ? "" : ",") + names(page);
    }
    CHECK(seen == "a9,b4,c6");

    // The size phase keeps its own position: every size candidate is read, smaller ones than a lead already returned
    // included, whatever the lead cursor did.
    const std::vector<int64_t> sizes{3, 4, 6, 9};
    CHECK(names(*s.db->pending_of_sizes(sizes, -1, 0, 100)) == "d3,b4,c6,a9");

    // A digest nothing leads to, and no digest, read nothing.
    CHECK(s.db->pending_of_leads(std::vector{digest(0x01)}, 0, 100)->empty());
    CHECK(s.db->pending_of_leads({}, 0, 100)->empty());

    // The answer's snapshot says a lead is waiting only while the switch for tags is on.
    AnswerRead read;
    read.quota = 1;
    CHECK(s.db->answer_snapshot(std::vector{digest(0xB2)}, read)->leads_pending);
    // A lead is a place to look and never a match: no digest has a row because a pending file's tag named it.
    CHECK(s.db->answer_snapshot(std::vector{digest(0xB2)}, read)->matches.at(0).empty());
    CHECK_FALSE(s.db->answer_snapshot(std::vector{digest(0x01)}, read)->leads_pending);
    CHECK_FALSE(s.db->answer_snapshot({}, read)->leads_pending);
    SettingsChange off;
    off.tags_enabled = false;
    REQUIRE(s.db->update_settings(off).has_value());
    CHECK_FALSE(s.db->answer_snapshot(std::vector{digest(0xB2)}, read)->leads_pending);
}

TEST_CASE("imprint db: a hashed file is re-armed for the digest it holds and for no other", "[imprint][db][digest]") {
    Store s{"yuzu_test_imprint_rearm_"};
    const auto fence = fence_now(*s.db);
    REQUIRE(*s.db->apply_enumeration(fence, s.volume,
                                     std::vector{enumerated("d", "a", 1, 5), enumerated("d", "b", 2, 5)}, {},
                                     position(fence, "c"), 1) == EnumerationStore::stored);
    const auto both = *s.db->pending_batch(-1, 0, 10);
    REQUIRE(both.size() == 2);
    Sha256Digest one{};
    one.fill(0x11);
    Sha256Digest other{};
    other.fill(0x22);
    for (const auto& f : both)
        REQUIRE(*s.db->record_digest(fence, f.file_row, f.size, f.mtime_ns, one, f.continuity,
                                     TagRecord{}, {f.size, f.file_row}, 7) == DigestRecord::recorded);
    const auto cursor = *s.db->digest_cursor();
    REQUIRE(s.db->pending_batch(-1, 0, 10)->empty());
    // another digest than the one stored: nothing is written
    CHECK(*s.db->rearm_hashed(fence, both[0].file_row, other) == Rearm::not_matching);
    CHECK(s.db->pending_batch(-1, 0, 10)->empty());
    // the stored digest: the row reads pending again with no digest, and its neighbour is untouched
    CHECK(*s.db->rearm_hashed(fence, both[0].file_row, one) == Rearm::rearmed);
    const auto again = *s.db->pending_batch(-1, 0, 10);
    REQUIRE(again.size() == 1);
    CHECK(again[0].file_row == both[0].file_row);
    CHECK(again[0].continuity == both[0].continuity); // the stamp is kept: the next hash is judged against it
    CHECK(count_of(s, "SELECT count(*) FROM files WHERE sha256 IS NOT NULL") == "1");
    CHECK(*s.db->digest_cursor() == cursor);
    // a row that is pending already, or gone, is not re-armed
    CHECK(*s.db->rearm_hashed(fence, both[0].file_row, one) == Rearm::not_matching);
    CHECK(*s.db->rearm_hashed(fence, 99999, one) == Rearm::not_matching);
    // a stale fence writes nothing
    SettingsChange change;
    change.budget_bytes = 8LL << 30;
    REQUIRE(s.db->update_settings(change).has_value());
    CHECK(*s.db->rearm_hashed(fence, both[1].file_row, one) == Rearm::stale);
    CHECK(count_of(s, "SELECT count(*) FROM files WHERE sha256 IS NOT NULL") == "1");
}

TEST_CASE("imprint db: the pending and child directory selections use no temporary b-tree",
          "[imprint][db][digest]") {
    Store s{"yuzu_test_imprint_pending_plan_"};
    const auto fence = fence_now(*s.db);
    REQUIRE(*s.db->apply_enumeration(fence, s.volume, std::vector{enumerated("d", "a", 1, 1)}, {},
                                     position(fence, "c"), 1) == EnumerationStore::stored);
    for (const std::string& sql : {std::string{kPendingBatchSql}, std::string{kPendingOfSizeSql},
                                   std::string{kPendingOfRowSql}, std::string{kFirstNameSql},
                                   std::string{kChildDirsPageSql}}) {
        std::string text = sql;
        for (const char* param : {"?1", "?2", "?3"}) {
            for (auto at = text.find(param); at != std::string::npos; at = text.find(param))
                text.replace(at, 2, "1");
        }
        const auto plan = explain(s, text.c_str());
        INFO(sql << "\n" << plan);
        CHECK(plan.find("TEMP B-TREE") == std::string::npos);
        CHECK(plan.find("SEARCH") != std::string::npos);
    }
    CHECK(explain(s, "SELECT file_row FROM files WHERE hash_state = 'pending' AND size = 1 AND file_row > 1 "
                     "ORDER BY file_row LIMIT 1")
              .find("files_pending_by_size") != std::string::npos);
    CHECK(explain(s, "SELECT file_row FROM files WHERE hash_state = 'pending' AND (size, file_row) > (1, 1) "
                     "ORDER BY size, file_row LIMIT 1")
              .find("files_pending_by_size") != std::string::npos);
    // The verdict's counts of the files left out and of those pending read an index each, never the table.
    CHECK(explain(s, "SELECT count(*) FROM files WHERE hash_state = 'pending'").find("files_pending_by_size") !=
          std::string::npos);
    CHECK(explain(s, "SELECT count(*) FROM files WHERE hash_state IN ('unreadable', 'unstable', 'skipped') GROUP BY "
                     "hash_state")
              .find("files_left_out") != std::string::npos);
}

TEST_CASE("imprint db: a directory's children are found by parent through an index, never a scan of every directory",
          "[imprint][db][eviction]") {
    // Deleting a directory row cascades to its children (ON DELETE CASCADE on parent_dir_row) and the
    // coalescer walks a subtree the same way: both look children up by parent alone, which the unique
    // key (it leads with volume_id) cannot serve.
    Store s{"yuzu_test_imprint_children_plan_"};
    fill(s, 3, 1, 20);
    const auto plan = explain(s, "SELECT dir_row FROM dirs WHERE parent_dir_row = 1");
    INFO(plan);
    CHECK(plan.find("dirs_by_parent") != std::string::npos);
    CHECK(plan.find("SCAN") == std::string::npos);
    // The directory delete itself: its dependents are the rows of that same lookup.
    const auto del = explain(s, "DELETE FROM dirs WHERE dir_row = 1");
    INFO(del);
    CHECK(del.find("SCAN") == std::string::npos);
}

TEST_CASE("imprint db: a directory named in UTF-8 reads back the same through a pending path, an eviction row and a coalesce",
          "[imprint][db][digest][eviction]") {
    // Scope paths are plain '/'-joined bytes on every OS: no path library converts them, so a name
    // outside ASCII is never changed by a code page, and every row spells it as the walker did.
    Store s{"yuzu_test_imprint_utf8_"};
    const auto fence = fence_now(*s.db);
    const std::string dir = "caf\xC3\xA9/\xE6\x97\xA5\xE6\x9C\xAC";
    REQUIRE(*s.db->apply_enumeration(fence, s.volume, std::vector{enumerated(dir, "n\xC3\xA4me", 1, 5, 40)}, {},
                                     position(fence, "c"), 1) == EnumerationStore::stored);
    const auto pending = *s.db->pending_batch(-1, 0, 10);
    REQUIRE(pending.size() == 1);
    CHECK(pending[0].path == "/vol/a/" + dir + "/n\xC3\xA4me");

    const auto evicted = s.db->evict_coldest(s.volume, 100, 50);
    REQUIRE(evicted.has_value());
    CHECK(evicted->scope == "/vol/a/" + dir);
    const auto cov = s.db->coverage(s.volume);
    REQUIRE(cov.has_value());
    REQUIRE(cov->size() == 1);
    CHECK((*cov)[0].scope_path == "/vol/a/" + dir);
}

TEST_CASE("imprint db: a digest is recorded only on the row that was hashed", "[imprint][db][digest]") {
    Store s{"yuzu_test_imprint_record_digest_"};
    const auto fence = fence_now(*s.db);
    REQUIRE(*s.db->apply_enumeration(fence, s.volume,
                                     std::vector{enumerated("d", "a", 1, 10), enumerated("d", "b", 2, 20)}, {},
                                     position(fence, "c"), 1) == EnumerationStore::stored);
    const auto pending = *s.db->pending_batch(-1, 0, 10);
    REQUIRE(pending.size() == 2);
    Sha256Digest sha{};
    sha.fill(0xab);
    const std::vector<std::uint8_t> continuity{1, 2, 3};
    const auto row_of = [&](const char* name) {
        return std::stoll(count_of(s, std::string{"SELECT file_row FROM paths WHERE name = '"} + name + "'"));
    };

    // A matching row takes the digest, an empty reason and the time; the position moves with it.
    const auto a = pending[0];
    CHECK(*s.db->record_digest(fence, a.file_row, a.size, a.mtime_ns, sha, continuity, TagRecord{}, {a.size, a.file_row}, 77) ==
          DigestRecord::recorded);
    CHECK(count_of(s, "SELECT hash_state || '/' || hex(sha256) || '/' || hex(continuity) || '/' || hashed_at || "
                      "'/[' || hash_reason || ']' FROM files WHERE file_row = " + std::to_string(a.file_row)) ==
          "hashed/" + [] {
              std::string hex;
              for (int i = 0; i < 32; ++i)
                  hex += "AB";
              return hex;
          }() + "/010203/77/[]");
    CHECK(*s.db->digest_cursor() == DigestCursor{a.size, a.file_row, 0, 0});
    CHECK(s.db->pending_batch(a.size, a.file_row, 10)->size() == 1);
    CHECK(row_of("a") == a.file_row);

    // A row a refresh re-armed (another size) is not recorded; the digest would describe other bytes.
    const auto b = pending[1];
    auto changed = enumerated("d", "b", 2, 21);
    REQUIRE(*s.db->apply_enumeration(fence, s.volume, std::vector{changed}, {}, position(fence, "c"), 2) ==
            EnumerationStore::stored);
    CHECK(*s.db->record_digest(fence, b.file_row, b.size, b.mtime_ns, sha, continuity, TagRecord{}, {b.size, b.file_row}, 78) ==
          DigestRecord::not_matching);
    CHECK(count_of(s, "SELECT hash_state || '/' || (sha256 IS NULL) FROM files WHERE file_row = " +
                          std::to_string(b.file_row)) == "pending/1");
    CHECK(s.db->digest_cursor()->after_size == b.size); // the pass still moves on
    // A row that is not pending is not recorded either.
    CHECK(*s.db->record_digest(fence, a.file_row, a.size, a.mtime_ns, sha, continuity, TagRecord{}, {a.size, a.file_row}, 79) ==
          DigestRecord::not_matching);
    CHECK(count_of(s, "SELECT hashed_at FROM files WHERE file_row = " + std::to_string(a.file_row)) == "77");
}

TEST_CASE("imprint db: a lead is stored on a new or re-armed pending row and ignored by a row judged the same",
          "[imprint][db][digest][tag]") {
    Store s{"yuzu_test_imprint_lead_put_"};
    const auto fence = fence_now(*s.db);
    const auto lead_of = [&](const std::string& name) {
        return count_of(s, "SELECT CASE WHEN lead_sha256 IS NULL THEN 'NULL' ELSE hex(lead_sha256) END FROM files WHERE file_row = "
                           "(SELECT file_row FROM paths WHERE name = '" + name + "')");
    };
    const auto hex_of = [](std::uint8_t byte) {
        std::string out;
        for (int i = 0; i < 32; ++i)
            out += std::format("{:02X}", byte);
        return out;
    };
    const auto put = [&](EnumeratedFile e, std::optional<std::uint8_t> lead) {
        if (lead) {
            e.file.lead = std::array<std::uint8_t, 32>{};
            e.file.lead->fill(*lead);
        }
        REQUIRE(*s.db->apply_enumeration(fence, s.volume, std::vector{std::move(e)}, {}, position(fence, "c"), 1) ==
                EnumerationStore::stored);
    };

    put(enumerated("d", "a", 1, 10), 0xA1); // a new row takes the lead
    CHECK(lead_of("a") == hex_of(0xA1));
    put(enumerated("d", "a", 1, 10), 0xB2); // the same sighting: the row, and its lead, stand
    CHECK(lead_of("a") == hex_of(0xA1));
    put(enumerated("d", "a", 1, 11), 0xC3); // another size re-arms the row, and the lead is the new sighting's
    CHECK(lead_of("a") == hex_of(0xC3));
    put(enumerated("d", "a", 1, 12), std::nullopt); // a re-armed row with no lead holds none
    CHECK(lead_of("a") == "NULL");
    put(enumerated("d", "b", 2, 5), std::nullopt); // a new row with no lead holds none
    CHECK(lead_of("b") == "NULL");
}

TEST_CASE("imprint db: a volume sync that replaces the volume resets what the tag work proved there",
          "[imprint][db][volumes][tag]") {
    Store s{"yuzu_test_imprint_reset_tags_"};
    const auto fence = fence_now(*s.db);
    {
        auto raw = raw_open(s.db_path());
        raw_exec(raw.get(), "UPDATE volumes SET tag_capable = 1, tag_writes = 4, tag_hits = 3, tag_misses = 2, "
                            "tag_refusals = 1");
    }
    VolumeSync unit;
    unit.volume_key = "vol-a";
    unit.mount_path = "/vol/a";
    unit.fs_type = "ext4";
    REQUIRE(s.db->apply_volume_sync(fence, unit, 5).has_value());
    const auto kept = *s.db->volume(s.volume);
    CHECK(kept.tag_capable);
    CHECK(kept.tag_writes == 4);
    CHECK(kept.tag_hits == 3);
    CHECK(kept.tag_misses == 2);
    CHECK(kept.tag_refusals == 1);
    unit.reset_tags = true;
    REQUIRE(s.db->apply_volume_sync(fence, unit, 6).has_value());
    const auto reset = *s.db->volume(s.volume);
    CHECK_FALSE(reset.tag_capable);
    CHECK(reset.tag_writes == 0);
    CHECK(reset.tag_hits == 0);
    CHECK(reset.tag_misses == 0);
    CHECK(reset.tag_refusals == 0);
}

TEST_CASE("imprint db: a recorded digest takes the tag outcome, clears the lead and counts on its volume",
          "[imprint][db][digest][tag]") {
    Store s{"yuzu_test_imprint_record_tag_"};
    const auto fence = fence_now(*s.db);
    const auto digest = [](std::uint8_t byte) {
        Sha256Digest d{};
        d.fill(byte);
        return d;
    };
    int next_id = 0;
    // One pending file per case, with the lead it was seen with (none when `lead` is empty).
    const auto record = [&](std::optional<std::uint8_t> lead, std::uint8_t hashed, TagRecord tag) {
        auto e = enumerated("d", "f" + std::to_string(++next_id), static_cast<std::uint8_t>(next_id), 5);
        if (lead) {
            e.file.lead = std::array<std::uint8_t, 32>{};
            e.file.lead->fill(*lead);
        }
        REQUIRE(*s.db->apply_enumeration(fence, s.volume, std::vector{e}, {}, position(fence, "c"), 1) ==
                EnumerationStore::stored);
        const auto row = std::stoll(
            count_of(s, "SELECT file_row FROM paths WHERE name = 'f" + std::to_string(next_id) + "'"));
        REQUIRE(*s.db->record_digest(fence, row, 5, 5000, digest(hashed), e.file.continuity, tag, {5, row}, 9) ==
                DigestRecord::recorded);
        return row;
    };
    const auto counts = [&] {
        const auto v = *s.db->volume(s.volume);
        return std::format("{}/{}/{}/{}/{}", v.tag_capable ? 1 : 0, v.tag_writes, v.tag_hits, v.tag_misses,
                           v.tag_refusals);
    };
    CHECK(counts() == "0/0/0/0/0");

    // a lead the hash confirms is a hit; the tag is stored, the lead cleared
    const auto confirmed = record(0x33, 0x33, TagRecord{"written", true});
    CHECK(count_of(s, "SELECT tag_state || '/' || (lead_sha256 IS NULL) FROM files WHERE file_row = " +
                          std::to_string(confirmed)) == "written/1");
    CHECK(counts() == "1/1/1/0/0");
    // a lead the hash refutes is a miss, and the written tag still counts
    record(0x44, 0x55, TagRecord{"written", true});
    CHECK(counts() == "1/2/1/1/0");
    // a tag that was already right, with no lead: a hit, no write
    record(std::nullopt, 0x66, TagRecord{"kept", true});
    CHECK(counts() == "1/2/2/1/0");
    // a written tag with no lead is a write and nothing more
    record(std::nullopt, 0x67, TagRecord{"written", true});
    CHECK(counts() == "1/3/2/1/0");
    // a refusal is counted and never marks the volume capable
    for (const char* refused : {"access_denied", "read_only", "ea_limit", "unsupported", "failed", "timeout", "busy"})
        record(std::nullopt, 0x77, TagRecord{refused, false});
    CHECK(counts() == "1/3/2/1/7");
    // no tag call is counted nowhere
    record(std::nullopt, 0x78, TagRecord{"none", false});
    CHECK(counts() == "1/3/2/1/7");
}

TEST_CASE("imprint db: a volume is marked tag capable only by a written or kept tag", "[imprint][db][digest][tag]") {
    Store s{"yuzu_test_imprint_capable_"};
    const auto fence = fence_now(*s.db);
    REQUIRE(*s.db->apply_enumeration(fence, s.volume, std::vector{enumerated("d", "a", 1, 5)}, {},
                                     position(fence, "c"), 1) == EnumerationStore::stored);
    const auto f = (*s.db->pending_batch(-1, 0, 10))[0];
    Sha256Digest sha{};
    sha.fill(1);
    REQUIRE(*s.db->record_digest(fence, f.file_row, f.size, f.mtime_ns, sha, f.continuity,
                                 TagRecord{"access_denied", false}, {f.size, f.file_row}, 3) == DigestRecord::recorded);
    CHECK_FALSE(s.db->volume(s.volume)->tag_capable);
}

TEST_CASE("imprint db: a row not recorded takes no tag outcome, and a stale fence stores nothing",
          "[imprint][db][digest][tag]") {
    Store s{"yuzu_test_imprint_record_tag_none_"};
    const auto fence = fence_now(*s.db);
    REQUIRE(*s.db->apply_enumeration(fence, s.volume, std::vector{enumerated("d", "a", 1, 5)}, {},
                                     position(fence, "c"), 1) == EnumerationStore::stored);
    const auto f = (*s.db->pending_batch(-1, 0, 10))[0];
    Sha256Digest sha{};
    sha.fill(1);
    // the size the row holds is not the size that was hashed
    CHECK(*s.db->record_digest(fence, f.file_row, f.size + 1, f.mtime_ns, sha, f.continuity,
                               TagRecord{"written", true}, {f.size, f.file_row}, 3) == DigestRecord::not_matching);
    CHECK(count_of(s, "SELECT tag_state FROM files WHERE file_row = " + std::to_string(f.file_row)) == "none");
    CHECK(count_of(s, "SELECT tag_writes || '/' || tag_capable FROM volumes") == "0/0");
    // a fence the settings have left
    SettingsChange change;
    change.enabled = false;
    REQUIRE(s.db->update_settings(change).has_value());
    CHECK(*s.db->record_digest(fence, f.file_row, f.size, f.mtime_ns, sha, f.continuity,
                               TagRecord{"written", true}, {f.size, f.file_row}, 4) == DigestRecord::stale);
    CHECK(count_of(s, "SELECT tag_writes || '/' || tag_capable FROM volumes") == "0/0");
    CHECK(count_of(s, "SELECT hash_state FROM files WHERE file_row = " + std::to_string(f.file_row)) == "pending");
}

TEST_CASE("imprint db: a row recorded with the stamp a confirming hash returned stays the same for that stamp",
          "[imprint][db][digest][tag]") {
    Store s{"yuzu_test_imprint_record_same_"};
    const auto fence = fence_now(*s.db);
    auto e = enumerated("d", "a", 1, 5);
    REQUIRE(*s.db->apply_enumeration(fence, s.volume, std::vector{e}, {}, position(fence, "c"), 1) ==
            EnumerationStore::stored);
    const auto f = (*s.db->pending_batch(-1, 0, 10))[0];
    // the stamp the confirming hash held stable: the change time after the tag set moved
    e.file.volume_id = s.volume;
    auto after_set = e.file;
    after_set.continuity = {1, 5, 11};
    after_set.changed_at = 11;
    Sha256Digest sha{};
    sha.fill(9);
    REQUIRE(*s.db->record_digest(fence, f.file_row, f.size, f.mtime_ns, sha, after_set.continuity,
                                 TagRecord{"written", true}, {f.size, f.file_row}, 3) == DigestRecord::recorded);
    REQUIRE(s.db->put_file(after_set).has_value());
    CHECK(count_of(s, "SELECT hash_state FROM files WHERE file_row = " + std::to_string(f.file_row)) == "hashed");
    // a sighting with the stamp from before the set differs, and the row is armed again
    REQUIRE(s.db->put_file(e.file).has_value());
    CHECK(count_of(s, "SELECT hash_state FROM files WHERE file_row = " + std::to_string(f.file_row)) == "pending");
}

TEST_CASE("imprint db: a file that stored no digest keeps a reason and sha256 stays NULL",
          "[imprint][db][digest]") {
    Store s{"yuzu_test_imprint_hash_state_"};
    const auto fence = fence_now(*s.db);
    REQUIRE(*s.db->apply_enumeration(
                fence, s.volume,
                std::vector{enumerated("d", "a", 1, 1), enumerated("d", "b", 2, 2), enumerated("d", "c", 3, 3)}, {},
                position(fence, "c"), 1) == EnumerationStore::stored);
    const auto rows = *s.db->pending_batch(-1, 0, 10);
    REQUIRE(rows.size() == 3);
    CHECK(rows[0].continuity == std::vector<std::uint8_t>{1, 1, 10}); // the batch hands over the stored evidence
    const auto state_of = [&](const PendingFile& f) {
        return count_of(s, "SELECT hash_state || '/' || hash_reason || '/' || (sha256 IS NULL) FROM files WHERE "
                           "file_row = " + std::to_string(f.file_row));
    };
    REQUIRE(*s.db->set_hash_state(fence, rows[0].file_row, DigestState::pending, "changed", {rows[0].size, rows[0].file_row}) ==
            FencedWrite::stored);
    REQUIRE(*s.db->set_hash_state(fence, rows[1].file_row, DigestState::skipped, "link", {rows[1].size, rows[1].file_row}) ==
            FencedWrite::stored);
    REQUIRE(*s.db->set_hash_state(fence, rows[2].file_row, DigestState::unreadable, "access_denied",
                                  {rows[2].size, rows[2].file_row}) == FencedWrite::stored);
    CHECK(state_of(rows[0]) == "pending/changed/1");
    CHECK(state_of(rows[1]) == "skipped/link/1");
    CHECK(state_of(rows[2]) == "unreadable/access_denied/1");
    // A file that stays pending keeps the evidence it was stored with; a skipped or unreadable one holds none.
    const auto continuity_of_row = [&](const PendingFile& f) {
        return count_of(s, "SELECT length(continuity) FROM files WHERE file_row = " + std::to_string(f.file_row));
    };
    CHECK(continuity_of_row(rows[0]) == "3");
    CHECK(continuity_of_row(rows[1]) == "");
    CHECK(continuity_of_row(rows[2]) == "");
    CHECK(*s.db->digest_cursor() == DigestCursor{rows[2].size, rows[2].file_row, 0, 0});
    // Only the pending one is offered again, and a skipped row is never returned.
    CHECK(s.db->pending_batch(-1, 0, 10)->size() == 1);
    // A row that is not pending is not rewritten.
    REQUIRE(*s.db->set_hash_state(fence, rows[1].file_row, DigestState::unreadable, "x", {0, 0}) ==
            FencedWrite::stored);
    CHECK(state_of(rows[1]) == "skipped/link/1");
}

TEST_CASE("imprint db: a digest planned under settings that are gone is not recorded",
          "[imprint][db][digest]") {
    Store s{"yuzu_test_imprint_digest_stale_"};
    const auto fence = fence_now(*s.db);
    REQUIRE(*s.db->apply_enumeration(fence, s.volume, std::vector{enumerated("d", "a", 1, 10)}, {},
                                     position(fence, "c"), 1) == EnumerationStore::stored);
    const auto f = (*s.db->pending_batch(-1, 0, 10))[0];
    SettingsChange list;
    list.excluded_dirs = std::vector<std::string>{host_dir("/srv/x")};
    REQUIRE(s.db->update_settings(list).has_value());
    Sha256Digest sha{};
    CHECK(*s.db->record_digest(fence, f.file_row, f.size, f.mtime_ns, sha, {}, TagRecord{}, {f.size, f.file_row}, 5) ==
          DigestRecord::stale);
    CHECK(*s.db->set_hash_state(fence, f.file_row, DigestState::skipped, "link", {f.size, f.file_row}) ==
          FencedWrite::stale);
    CHECK(count_of(s, "SELECT hash_state FROM files") == "pending");
    CHECK(*s.db->digest_cursor() == DigestCursor{});
}

TEST_CASE("imprint db: a refreshed file keeps the stamp it holds and the pass moves on",
          "[imprint][db][digest]") {
    Store s{"yuzu_test_imprint_refresh_file_"};
    const auto fence = fence_now(*s.db);
    REQUIRE(*s.db->apply_enumeration(fence, s.volume, std::vector{enumerated("d", "a", 1, 10)}, {},
                                     position(fence, "c"), 1) == EnumerationStore::stored);
    const auto f = (*s.db->pending_batch(-1, 0, 10))[0];
    FileInfo seen = enumerated("d", "a", 1, 25).file;
    seen.volume_id = s.volume;
    REQUIRE(*s.db->refresh_file(fence, seen, {f.size, f.file_row}) == FencedWrite::stored);
    CHECK(count_of(s, "SELECT size || '/' || hash_state || '/' || (sha256 IS NULL) FROM files") == "25/pending/1");
    CHECK(count_of(s, "SELECT count(*) FROM files") == "1");
    CHECK(*s.db->digest_cursor() == DigestCursor{f.size, f.file_row, 0, 0});

    SettingsChange list;
    list.excluded_dirs = std::vector<std::string>{host_dir("/srv/x")};
    REQUIRE(s.db->update_settings(list).has_value());
    seen.size = 99;
    CHECK(*s.db->refresh_file(fence, seen, {99, 7}) == FencedWrite::stale);
    CHECK(count_of(s, "SELECT size FROM files") == "25");
    CHECK(*s.db->digest_cursor() == DigestCursor{f.size, f.file_row, 0, 0});
}

TEST_CASE("imprint db: a digest pass is stamped when it starts and when it ends", "[imprint][db][digest]") {
    Store s{"yuzu_test_imprint_digest_pass_"};
    const auto fence = fence_now(*s.db);
    REQUIRE(*s.db->apply_enumeration(fence, s.volume, std::vector{enumerated("d", "a", 1, 10)}, {},
                                     position(fence, "c"), 1) == EnumerationStore::stored);
    const auto f = (*s.db->pending_batch(-1, 0, 10))[0];
    REQUIRE(*s.db->mark_digest_pass(fence, DigestPass::started, 100) == FencedWrite::stored);
    CHECK(*s.db->digest_cursor() == DigestCursor{0, 0, 100, 0});
    REQUIRE(*s.db->set_hash_state(fence, f.file_row, DigestState::pending, "busy", {f.size, f.file_row}) ==
            FencedWrite::stored);
    // The end of the pass returns the position to the start and keeps the start stamp.
    REQUIRE(*s.db->mark_digest_pass(fence, DigestPass::completed, 160) == FencedWrite::stored);
    CHECK(*s.db->digest_cursor() == DigestCursor{0, 0, 100, 160});
    CHECK(s.db->pending_batch(0, 0, 10)->size() == 1);

    SettingsChange list;
    list.excluded_dirs = std::vector<std::string>{host_dir("/srv/x")};
    REQUIRE(s.db->update_settings(list).has_value());
    CHECK(*s.db->mark_digest_pass(fence, DigestPass::started, 200) == FencedWrite::stale);
    CHECK(*s.db->mark_digest_pass(fence, DigestPass::completed, 200) == FencedWrite::stale);
    CHECK(*s.db->digest_cursor() == DigestCursor{0, 0, 100, 160});
}

TEST_CASE("imprint db: a volume sync adds, restores, marks and detaches volumes in one fenced step",
          "[imprint][db][volumes]") {
    Store s{"yuzu_test_imprint_volume_sync_"};
    const auto fence = fence_now(*s.db);
    const auto state_of = [&](int64_t id) { return to_string(s.db->volume(id)->state); };
    VolumeSync unit;
    unit.volume_key = "k2";
    unit.mount_path = "/two";
    unit.fs_type = "ext4";
    BaselineProgress progress;
    progress.phase = BaselinePhase::enumerated;
    progress.policy = fence.policy;
    progress.volume_identity = "id-1";
    unit.progress = progress;
    unit.notes.push_back({"/two", CoverageKind::excluded, "operator_excluded", 1});
    unit.notes.push_back({"/two", CoverageKind::gap, "plan_partial", 0});
    const auto added = *s.db->apply_volume_sync(fence, unit, 10);
    REQUIRE_FALSE(added.stale);
    CHECK(added.volume_id != s.volume);
    CHECK(state_of(added.volume_id) == std::string{"building"});
    CHECK(s.db->progress(added.volume_id)->value().volume_identity == "id-1");
    CHECK(s.db->coverage(added.volume_id)->size() == 2);
    CHECK(s.db->volumes()->size() == 2);

    // a known unit keeps a state of its own (capped), and the plan being whole retracts the partial row
    REQUIRE(s.db->set_volume_state(added.volume_id, VolumeState::capped, 11).has_value());
    unit.progress.reset();
    unit.notes.clear();
    unit.retract_plan_partial = true;
    CHECK(s.db->apply_volume_sync(fence, unit, 12)->volume_id == added.volume_id);
    CHECK(state_of(added.volume_id) == std::string{"capped"});
    REQUIRE(s.db->coverage(added.volume_id)->size() == 1);
    CHECK(s.db->coverage(added.volume_id)->front().reason == "operator_excluded");

    // detached, then back in the plan: building again
    VolumeSync gone;
    gone.role = VolumeRole::detached;
    gone.volume_key = "k2";
    CHECK(s.db->apply_volume_sync(fence, gone, 13)->volume_id == added.volume_id);
    CHECK(state_of(added.volume_id) == std::string{"detached"});
    CHECK(s.db->apply_volume_sync(fence, unit, 14)->volume_id == added.volume_id);
    CHECK(state_of(added.volume_id) == std::string{"building"});

    // a volume the store never held is not added by a detach
    gone.volume_key = "never";
    CHECK(s.db->apply_volume_sync(fence, gone, 15)->volume_id == 0);
    CHECK(s.db->volumes()->size() == 2);

    // an unsupported volume reads unsupported from its first sight
    VolumeSync fat;
    fat.role = VolumeRole::unsupported;
    fat.volume_key = "fat";
    fat.mount_path = "/fat";
    fat.fs_type = "vfat";
    const auto fat_id = s.db->apply_volume_sync(fence, fat, 16)->volume_id;
    CHECK(state_of(fat_id) == std::string{"unsupported"});

    // under a fence the settings have left, nothing is stored
    SettingsChange list;
    list.excluded_dirs = std::vector<std::string>{host_dir("/srv/x")};
    REQUIRE(s.db->update_settings(list).has_value());
    unit.volume_key = "k3";
    CHECK(s.db->apply_volume_sync(fence, unit, 17)->stale);
    CHECK(s.db->volumes()->size() == 3);
}

TEST_CASE("imprint db: a volume sync writes the volume's row only when it differs, and keeps tag_capable",
          "[imprint][db][volumes]") {
    Store s{"yuzu_test_imprint_volume_row_"};
    const auto fence = fence_now(*s.db);
    VolumeSync unit;
    unit.volume_key = "vol-a";
    unit.mount_path = "/vol/a";
    unit.fs_type = "ext4";
    {
        auto raw = raw_open(s.db_path());
        raw_exec(raw.get(), "CREATE TABLE yuzu_test_writes(n); CREATE TRIGGER yuzu_test_volumes_written AFTER UPDATE ON "
                            "volumes BEGIN INSERT INTO yuzu_test_writes VALUES (1); END");
    }
    // the same mount and filesystem: the idle step makes no write to the row
    CHECK(s.db->apply_volume_sync(fence, unit, 5)->volume_id == s.volume);
    CHECK(count_of(s, "SELECT count(*) FROM yuzu_test_writes") == "0");
    // another mount point is written once
    unit.mount_path = "/vol/b";
    CHECK(s.db->apply_volume_sync(fence, unit, 6)->volume_id == s.volume);
    CHECK(count_of(s, "SELECT mount_path FROM volumes WHERE volume_id = " + std::to_string(s.volume)) == "/vol/b");
    CHECK(count_of(s, "SELECT count(*) FROM yuzu_test_writes") == "1");
    // a set tag_capable survives a sync that changes the row
    {
        auto raw = raw_open(s.db_path());
        raw_exec(raw.get(), "UPDATE volumes SET tag_capable = 1");
    }
    unit.fs_type = "xfs";
    CHECK(s.db->apply_volume_sync(fence, unit, 7)->volume_id == s.volume);
    CHECK(s.db->volume(s.volume)->fs_type == "xfs");
    CHECK(s.db->volume(s.volume)->tag_capable);
}

TEST_CASE("imprint db: the root directory of a volume is found once it holds an entry", "[imprint][db][volumes]") {
    Store s{"yuzu_test_imprint_root_dir_"};
    const auto fence = fence_now(*s.db);
    const int64_t empty = *s.db->upsert_volume("empty", "/empty", "ext4", false, 1);
    CHECK_FALSE(s.db->root_dir(empty)->has_value());
    REQUIRE(*s.db->apply_enumeration(fence, s.volume, std::vector{enumerated("d", "a", 1, 1)}, {},
                                     position(fence, "c"), 1) == EnumerationStore::stored);
    const auto root = s.db->root_dir(s.volume);
    REQUIRE(root->has_value());
    CHECK(count_of(s, "SELECT count(*) FROM dirs WHERE parent_dir_row IS NULL AND dir_row = " +
                          std::to_string(**root)) == "1");
}

TEST_CASE("imprint db: an exclusion change replaces the operator's rows and restarts the walk in one step",
          "[imprint][db][volumes]") {
    Store s{"yuzu_test_imprint_exclusion_change_"};
    const auto fence = fence_now(*s.db);
    REQUIRE(*s.db->apply_enumeration(fence, s.volume, std::vector{enumerated("d", "a", 1, 1)}, {},
                                     position(fence, "cursor"), 1) == EnumerationStore::stored);
    REQUIRE(s.db->record_coverage(s.volume, "/old", CoverageKind::excluded, "operator_excluded", 1, 2).has_value());
    REQUIRE(s.db->record_coverage(s.volume, "/gone", CoverageKind::excluded, "network_mount", 1, 2).has_value());
    REQUIRE(s.db->record_coverage(s.volume, "/slow", CoverageKind::failed, "dir_unreadable", 1, 2).has_value());

    BaselineProgress fresh;
    fresh.policy = fence.policy;
    fresh.volume_identity = "id";
    const std::vector<CoverageNote> now_excluded{{"/new", CoverageKind::excluded, "operator_excluded", 1}};
    REQUIRE(*s.db->apply_exclusion_change(fence, s.volume, fresh, now_excluded, {}, 9) == FencedWrite::stored);
    std::vector<std::string> left;
    for (const auto& c : *s.db->coverage(s.volume))
        left.push_back(c.scope_path + " " + c.reason);
    CHECK(left == std::vector<std::string>{"/gone network_mount", "/new operator_excluded", "/slow dir_unreadable"});
    const auto progress = *s.db->progress(s.volume);
    REQUIRE(progress.has_value());
    CHECK(progress->walk_cursor.empty());
    CHECK(progress->volume_identity == "id");

    SettingsChange list;
    list.excluded_dirs = std::vector<std::string>{host_dir("/srv/x")};
    REQUIRE(s.db->update_settings(list).has_value());
    CHECK(*s.db->apply_exclusion_change(fence, s.volume, fresh, {}, {}, 10) == FencedWrite::stale);
    CHECK(s.db->coverage(s.volume)->size() == 3);
}

TEST_CASE("imprint db: a walk that starts again drops the rows of the earlier walk and its last clean pass",
          "[imprint][db][volumes]") {
    Store s{"yuzu_test_imprint_restart_walk_"};
    const auto fence = fence_now(*s.db);
    // A standing failed row, two rows pass 3 wrote, and pass 3 as the volume's last clean pass.
    const auto earlier_walk = [&] {
        REQUIRE(s.db->record_coverage(s.volume, "/slow", CoverageKind::failed, "dir_unreadable", 1, 2, 0).has_value());
        REQUIRE(s.db->record_coverage(s.volume, "/g", CoverageKind::gap, "walk_stalled", 0, 2, 3).has_value());
        REQUIRE(s.db->record_coverage(s.volume, "/f", CoverageKind::failed, "entry_unreadable", 2, 2, 3).has_value());
        auto raw = raw_open(s.db_path());
        raw_exec(raw.get(), "UPDATE volumes SET coverage_generation = 3");
    };
    const auto rows = [&] {
        std::string out;
        for (const auto& c : *s.db->coverage(s.volume))
            out += (out.empty() ? "" : "; ") + c.scope_path + " " + c.reason;
        return out;
    };
    BaselineProgress fresh;
    fresh.policy = fence.policy;
    fresh.volume_identity = "id";

    earlier_walk();
    REQUIRE(*s.db->apply_exclusion_change(fence, s.volume, fresh, {}, {}, 9) == FencedWrite::stored);
    CHECK(rows() == "/slow dir_unreadable");
    CHECK(s.db->volume(s.volume)->coverage_generation == 0);
    const auto facts = *s.db->volume_facts(s.volume);
    CHECK(facts.gaps == 0);
    CHECK(facts.failed == 1); // the standing row still counts

    earlier_walk();
    VolumeSync replaced;
    replaced.volume_key = "vol-a";
    replaced.mount_path = "/vol/a";
    replaced.fs_type = "ext4";
    replaced.recount = true;
    replaced.progress = fresh;
    replaced.notes.push_back({"/vol/a", CoverageKind::gap, "volume_replaced", 0, true});
    REQUIRE_FALSE(s.db->apply_volume_sync(fence, replaced, 10)->stale);
    CHECK(rows() == "/slow dir_unreadable; /vol/a volume_replaced"); // the new walk's note is written after the drop
    CHECK(s.db->volume(s.volume)->coverage_generation == 0);
}

TEST_CASE("imprint db: a stored directory is purged by row in bounded batches", "[imprint][db][purge]") {
    Store s{"yuzu_test_imprint_purge_"};
    const auto fence = fence_now(*s.db);
    // a/b/c holds three names (one a hard link whose other name is in z), a/b and a hold one each, z
    // holds a name of its own and the link's other name.
    REQUIRE(*s.db->apply_enumeration(
                fence, s.volume,
                std::vector{enumerated("a/b/c", "f1", 1, 1), enumerated("a/b/c", "f4", 2, 1),
                            enumerated("a/b/c", "h", 9, 1), enumerated("a/b", "f2", 3, 1),
                            enumerated("a", "f3", 4, 1), enumerated("z", "s1", 5, 1),
                            enumerated("z", "h2", 9, 1)},
                {}, position(fence, "c"), 1) == EnumerationStore::stored);
    const auto dir_row = [&](const char* name) {
        return std::stoll(count_of(s, std::string{"SELECT dir_row FROM dirs WHERE name = '"} + name + "'"));
    };
    const auto a = dir_row("a");
    const auto consistent = [&] {
        auto raw = raw_open(s.db_path());
        raw_exec(raw.get(), "PRAGMA foreign_keys=ON");
        CHECK(raw_text(raw.get(), "SELECT count(*) FROM pragma_foreign_key_check") == "0");
        CHECK(raw_text(raw.get(), "SELECT count(*) FROM files WHERE NOT EXISTS "
                                  "(SELECT 1 FROM paths WHERE paths.file_row = files.file_row)") == "0");
    };

    int64_t removed = 0;
    int calls = 0;
    for (PurgeStep step; !step.done && calls < 50; ++calls) {
        const auto r = s.db->purge_dir(fence, s.volume, a, /*keep_row=*/false, 2);
        REQUIRE(r.has_value());
        step = *r;
        CHECK_FALSE(step.stale);
        removed += step.removed;
        consistent();
        CHECK(step.removed <= 2); // a bounded batch
        if (step.done)
            break;
    }
    CHECK(removed == 5);
    CHECK(calls > 2); // several calls, not one sweep
    CHECK(count_of(s, "SELECT count(*) FROM dirs WHERE name IN ('a', 'b', 'c')") == "0");
    // The sibling and the link's name outside the scope survive, with their file rows.
    CHECK(count_of(s, "SELECT group_concat(name) FROM (SELECT name FROM paths ORDER BY name)") == "h2,s1");
    CHECK(count_of(s, "SELECT count(*) FROM files") == "2");
    CHECK(count_of(s, "SELECT count(*) FROM dirs WHERE name = 'z'") == "1");
    // A directory already gone is done at once.
    CHECK(s.db->purge_dir(fence, s.volume, a, false, 2)->done);
}

TEST_CASE("imprint db: a doomed subtree is removed across calls, a batch each, and the mark goes with it",
          "[imprint][db][purge][doomed]") {
    Store s{"yuzu_test_imprint_doomed_"};
    const auto fence = fence_now(*s.db);
    REQUIRE(*s.db->apply_enumeration(
                fence, s.volume,
                std::vector{enumerated("a", "f1", 1, 1), enumerated("a", "f2", 2, 1), enumerated("a/b", "f3", 3, 1),
                            enumerated("a/b", "f4", 4, 1), enumerated("a/b/c", "f5", 5, 1),
                            enumerated("a/b/c", "f6", 6, 1), enumerated("z", "s1", 7, 1)},
                {}, position(fence, "c"), 1) == EnumerationStore::stored);
    const auto dir_row = [&](const char* name) {
        return std::stoll(count_of(s, std::string{"SELECT dir_row FROM dirs WHERE name = '"} + name + "'"));
    };
    const std::vector<int64_t> top{dir_row("a")};
    REQUIRE(*s.db->doom_dirs(fence, s.volume, top, 1) == FencedWrite::stored);
    // One write marks the whole subtree: the descendants carry no mark of their own.
    CHECK(count_of(s, "SELECT count(*) FROM dirs WHERE doomed = 1") == "1");

    int calls = 0;
    int64_t removed = 0;
    for (PurgeStep step; !step.done && calls < 50; ++calls) {
        const auto r = s.db->purge_doomed(fence, s.volume, 2, 1);
        REQUIRE(r.has_value());
        step = *r;
        removed += step.removed;
        CHECK(step.removed <= 2); // a bounded batch
    }
    CHECK(calls == 3); // six names, two a call: the purge spans calls
    CHECK(removed == 6);
    CHECK(count_of(s, "SELECT count(*) FROM dirs WHERE name IN ('a', 'b', 'c')") == "0");
    CHECK(count_of(s, "SELECT count(*) FROM dirs WHERE doomed = 1") == "0");
    CHECK(count_of(s, "SELECT group_concat(name) FROM paths") == "s1"); // the sibling stands
    CHECK(s.db->purge_doomed(fence, s.volume, 2, 1)->done);               // nothing doomed: done at once
}

TEST_CASE("imprint db: a doomed volume root is emptied and kept, and a stale fence removes nothing",
          "[imprint][db][purge][doomed]") {
    Store s{"yuzu_test_imprint_doomed_root_"};
    const auto fence = fence_now(*s.db);
    REQUIRE(*s.db->apply_enumeration(fence, s.volume,
                                     std::vector{enumerated("", "top", 1, 1), enumerated("d", "x", 2, 1)}, {},
                                     position(fence, "c"), 1) == EnumerationStore::stored);
    const std::vector<int64_t> top{s.root};
    REQUIRE(*s.db->doom_dirs(fence, s.volume, top, 1) == FencedWrite::stored);

    SettingsChange change;
    change.excluded_dirs = std::vector<std::string>{host_dir("/elsewhere")};
    REQUIRE(s.db->update_settings(change).has_value()); // the settings moved: `fence` is stale
    CHECK(s.db->purge_doomed(fence, s.volume, 10, 1)->stale);
    CHECK(*s.db->doom_dirs(fence, s.volume, top, 1) == FencedWrite::stale);
    CHECK(count_of(s, "SELECT count(*) FROM paths") == "2");

    const auto live = fence_now(*s.db);
    PurgeStep step;
    for (int i = 0; i < 20 && !step.done; ++i)
        step = *s.db->purge_doomed(live, s.volume, 10, 1);
    CHECK(step.done);
    CHECK(count_of(s, "SELECT count(*) FROM paths") == "0");
    CHECK(count_of(s, "SELECT count(*) FROM dirs WHERE dir_row = " + std::to_string(s.root) + " AND doomed = 0") == "1");
}

TEST_CASE("imprint db: purging a volume root empties it and keeps its row", "[imprint][db][purge]") {
    Store s{"yuzu_test_imprint_purge_root_"};
    const auto fence = fence_now(*s.db);
    REQUIRE(*s.db->apply_enumeration(
                fence, s.volume,
                std::vector{enumerated("", "top", 1, 1), enumerated("d", "x", 2, 1), enumerated("d/e", "y", 3, 1)},
                {}, position(fence, "c"), 1) == EnumerationStore::stored);
    bool done = false;
    for (int i = 0; i < 20 && !done; ++i)
        done = s.db->purge_dir(fence, s.volume, s.root, /*keep_row=*/true, 10)->done;
    CHECK(done);
    CHECK(count_of(s, "SELECT count(*) FROM paths") == "0");
    CHECK(count_of(s, "SELECT count(*) FROM files") == "0");
    CHECK(count_of(s, "SELECT count(*) FROM dirs") == "1");
    CHECK(count_of(s, "SELECT dir_row FROM dirs") == std::to_string(s.root));
    // The root another volume owns is not this volume's to purge.
    const auto other = *s.db->upsert_volume("vol-b", "/vol/b", "ext4", false, 1);
    const auto other_root = *s.db->ensure_dir(other, std::nullopt, "", 0, 0);
    CHECK(s.db->purge_dir(fence, s.volume, other_root, true, 10)->done);
    CHECK(count_of(s, "SELECT count(*) FROM dirs") == "2");
}

TEST_CASE("imprint db: a purge planned under settings that are gone removes nothing", "[imprint][db][purge]") {
    Store s{"yuzu_test_imprint_purge_stale_"};
    const auto fence = fence_now(*s.db);
    REQUIRE(*s.db->apply_enumeration(fence, s.volume, std::vector{enumerated("d", "x", 1, 1)}, {},
                                     position(fence, "c"), 1) == EnumerationStore::stored);
    SettingsChange off;
    off.enabled = false;
    REQUIRE(s.db->update_settings(off).has_value());
    const auto step = *s.db->purge_dir(fence, s.volume, s.root, true, 10);
    CHECK(step.stale);
    CHECK_FALSE(step.done);
    CHECK(step.removed == 0);
    CHECK(count_of(s, "SELECT count(*) FROM paths") == "1");
}

TEST_CASE("imprint db: child directories page in name order and resume after the last name",
          "[imprint][db][purge]") {
    Store s{"yuzu_test_imprint_child_dirs_"};
    const auto fence = fence_now(*s.db);
    REQUIRE(*s.db->apply_enumeration(
                fence, s.volume,
                std::vector{enumerated("Beta", "x", 1, 1), enumerated("alpha", "x", 2, 1), enumerated("alpha/under", "x", 3, 1),
                            enumerated("beta", "x", 4, 1), enumerated("gamma", "x", 5, 1)},
                {}, position(fence, "c"), 1) == EnumerationStore::stored);
    std::string seen;
    std::string after;
    for (int guard = 0; guard < 10; ++guard) {
        const auto page = *s.db->child_dirs_page(s.volume, s.root, after, 2);
        if (page.empty())
            break;
        for (const auto& d : page)
            seen += (seen.empty() ? "" : ",") + d.name;
        after = page.back().name;
    }
    CHECK(seen == "Beta,alpha,beta,gamma"); // byte order: every spelling is its own directory
    CHECK(s.db->child_dirs_page(s.volume, s.root, "gamma", 5)->empty());
    CHECK(s.db->child_dirs_page(s.volume + 1, s.root, "", 5)->empty());
    // Directories of another parent are not offered.
    const auto alpha = std::stoll(count_of(s, "SELECT dir_row FROM dirs WHERE name = 'alpha'"));
    CHECK(s.db->child_dirs_page(s.volume, alpha, "", 5)->size() == 1);
}

namespace {

/// One directory `name` under `parent` holding `files` names; coldest first by `when`.
int64_t add_dir_with_files(Store& s, std::optional<int64_t> parent, const char* name, int depth,
                           int64_t when, int files) {
    const auto dir = *s.db->ensure_dir(s.volume, parent, name, depth, when);
    for (int i = 0; i < files; ++i) {
        FileInfo f;
        f.volume_id = s.volume;
        f.file_id[0] = static_cast<std::uint8_t>(dir & 0xff);
        f.file_id[1] = static_cast<std::uint8_t>(i);
        f.file_id[2] = 0x77;
        f.incarnation_known = true;
        if (!s.db->add_path(*s.db->put_file(f), dir, "n" + std::to_string(i)))
            FAIL("add_dir_with_files");
    }
    return dir;
}

} // namespace

TEST_CASE("imprint db: at the coverage ceiling a sibling group becomes one row for its parent",
          "[imprint][db][eviction][coalescing]") {
    OpenSeams seams;
    seams.max_coverage_rows = 4;
    Store s{"yuzu_test_imprint_coalesce_", seams};
    // The parent's name is outside ASCII: the subtree is found by walking its '/'-split path.
    const char* const kP = "p\xC3\xA9";
    const auto p = add_dir_with_files(s, s.root, kP, 1, 5, 2);
    add_dir_with_files(s, p, "a", 2, 10, 2);
    add_dir_with_files(s, p, "b", 2, 11, 2);
    add_dir_with_files(s, p, "c", 2, 12, 2);
    add_dir_with_files(s, p, "d", 2, 100, 3); // warm: not evicted yet, below p
    add_dir_with_files(s, s.root, "q", 1, 13, 1);
    add_dir_with_files(s, s.root, "r", 1, 14, 1);
    // p is touched last, so the three children are the coldest directories that hold names.
    REQUIRE(s.db->ensure_dir(s.volume, s.root, kP, 1, 200).has_value());

    for (const char* expect : {"a", "b", "c"}) {
        const auto r = s.db->evict_coldest(s.volume, 100, 1);
        REQUIRE(r.has_value());
        CHECK(r->scope == scope_of(kP) + "/" + expect);
    }
    const auto q = s.db->evict_coldest(s.volume, 100, 2);
    CHECK(q->scope == scope_of("q"));
    CHECK(count_of(s, "SELECT count(*) FROM coverage") == "4"); // at the ceiling

    // The next eviction needs a row: p/a, p/b and p/c are folded into one row for p, and p's
    // remaining entries (its own names and everything under p/d) go in the same transaction.
    const auto r = s.db->evict_coldest(s.volume, 100, 3);
    REQUIRE(r.has_value());
    CHECK(r->scope == scope_of("r"));
    const auto cov = s.db->coverage(s.volume);
    REQUIRE(cov.has_value());
    std::vector<std::string> scopes;
    for (const auto& row : *cov)
        scopes.push_back(row.scope_path);
    CHECK(scopes == std::vector<std::string>{scope_of(kP), scope_of("q"), scope_of("r")});
    for (const auto& row : *cov) {
        CHECK(row.kind == "evicted");
        CHECK(row.scope_path != "/vol/a"); // never a row for the volume root
    }
    // 6 evicted by a, b, c + p's 2 own names + p/d's 3 names.
    CHECK((*cov)[0].entries == 6 + 2 + 3);
    CHECK(count_of(s, "SELECT count(*) FROM paths WHERE dir_row IN (SELECT dir_row FROM dirs "
                      "WHERE name IN ('p\xC3\xA9', 'a', 'b', 'c', 'd'))") == "0");
}

namespace {

/// `count` names in directory `dir_row`, each its own file, inserted through a second connection in
/// ONE transaction (a per-name commit would cost seconds).
void bulk_names(const Store& s, int64_t dir_row, int count) {
    auto raw = raw_open(s.db_path());
    raw_exec(raw.get(), "PRAGMA foreign_keys=ON; BEGIN IMMEDIATE");
    const std::string tag = std::to_string(1000000 + dir_row); // the incarnation marks these files
    raw_exec(raw.get(),
             ("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < " +
              std::to_string(count) + ") INSERT INTO files(volume_id, file_id, incarnation, "
              "incarnation_known, size, mtime_ns, hash_state, changed_at) SELECT " +
              std::to_string(s.volume) + ", CAST(printf('%016d', i) AS BLOB), " + tag +
              ", 1, 1, 1, 'pending', 1 FROM n").c_str());
    raw_exec(raw.get(), ("INSERT INTO paths(file_row, dir_row, name) SELECT file_row, " +
                         std::to_string(dir_row) + ", 'n' || file_row FROM files WHERE incarnation = " +
                         tag).c_str());
    raw_exec(raw.get(), "COMMIT");
}

} // namespace

TEST_CASE("imprint db: a group holding more names than one coalesce may remove is refused untouched",
          "[imprint][db][eviction][coalescing]") {
    // ADV-C5: the names a coalesce deletes are counted before any is deleted, against a budget of
    // kMaxCoalesceNames for the whole call. Over it nothing is deleted, no row is merged, and the
    // volume reads capped, exactly as for the directory bound.
    OpenSeams seams;
    seams.max_coverage_rows = 2;
    Store s{"yuzu_test_imprint_coalesce_names_", seams};
    const auto p = add_dir_with_files(s, s.root, "p", 1, 5, 0);
    add_dir_with_files(s, p, "a", 2, 10, 2);
    add_dir_with_files(s, p, "b", 2, 11, 2);
    const auto warm = add_dir_with_files(s, p, "d", 2, 100, 1); // warm: not evicted before the others
    bulk_names(s, warm, static_cast<int>(kMaxCoalesceNames)); // 4097 names below p with the one above
    add_dir_with_files(s, s.root, "q", 1, 13, 1);
    REQUIRE(s.db->ensure_dir(s.volume, s.root, "p", 1, 200).has_value()); // p is touched last
    REQUIRE(s.db->evict_coldest(s.volume, 100, 1)->evicted); // p/a
    REQUIRE(s.db->evict_coldest(s.volume, 100, 2)->evicted); // p/b: two rows, the ceiling

    // q needs a row, the only group is p's two rows, and p holds one name over the budget.
    const auto refused = s.db->evict_coldest(s.volume, 100, 3);
    REQUIRE(refused.has_value());
    CHECK(refused->blocked);
    CHECK_FALSE(refused->evicted);
    CHECK(s.db->volume(s.volume)->state == VolumeState::capped);
    CHECK(count_of(s, "SELECT count(*) FROM coverage") == "2"); // p/a and p/b: nothing merged
    CHECK(count_of(s, "SELECT count(*) FROM paths WHERE dir_row = " + std::to_string(warm)) ==
          std::to_string(kMaxCoalesceNames + 1));
    CHECK(count_of(s, "SELECT count(*) FROM paths WHERE dir_row = (SELECT dir_row FROM dirs "
                      "WHERE name = 'q')") == "1");

    // One name fewer is exactly the budget: the group is merged, p's row is true, q gets its row.
    {
        auto raw = raw_open(s.db_path());
        raw_exec(raw.get(), "DELETE FROM paths WHERE path_row = (SELECT min(path_row) FROM paths WHERE "
                            "dir_row = (SELECT dir_row FROM dirs WHERE name = 'd'))");
    }
    const auto merged = s.db->evict_coldest(s.volume, 100, 4);
    REQUIRE(merged.has_value());
    CHECK(merged->evicted);
    CHECK(merged->scope == scope_of("q"));
    const auto cov = s.db->coverage(s.volume);
    REQUIRE(cov.has_value());
    REQUIRE(cov->size() == 2);
    CHECK((*cov)[0].scope_path == scope_of("p"));
    CHECK((*cov)[0].entries == 4 + kMaxCoalesceNames); // a and b's four, and the names removed now
    CHECK((*cov)[1].scope_path == scope_of("q"));
    CHECK(count_of(s, "SELECT count(*) FROM paths WHERE dir_row IN (SELECT dir_row FROM dirs "
                      "WHERE name IN ('p', 'a', 'b', 'd'))") == "0");
}

TEST_CASE("imprint db: a merge is several transactions, the parent's row first and the log folded back between",
          "[imprint][db][eviction][coalescing]") {
    OpenSeams seams;
    seams.max_coverage_rows = 2;
    std::vector<std::string> names_left, parent_rows;
    std::vector<std::uintmax_t> log_bytes;
    std::filesystem::path path;
    seams.between_merge_parts = [&] {
        std::error_code ec;
        const auto size = std::filesystem::file_size(path.string() + "-wal", ec);
        log_bytes.push_back(ec ? 0 : size);
        auto raw = raw_open(path);
        names_left.push_back(raw_text(raw.get(), "SELECT count(*) FROM paths WHERE dir_row = (SELECT dir_row FROM "
                                                 "dirs WHERE name = 'd')"));
        parent_rows.push_back(raw_text(raw.get(), "SELECT entries FROM coverage WHERE scope_path LIKE '%/p'"));
    };
    Store s{"yuzu_test_imprint_coalesce_parts_", seams};
    path = s.db_path();
    const auto p = add_dir_with_files(s, s.root, "p", 1, 5, 0);
    add_dir_with_files(s, p, "a", 2, 10, 2);
    add_dir_with_files(s, p, "b", 2, 11, 2);
    const auto warm = add_dir_with_files(s, p, "d", 2, 100, 1);
    bulk_names(s, warm, 1200); // 1201 names: two full transactions and a part
    add_dir_with_files(s, s.root, "q", 1, 13, 1);
    REQUIRE(s.db->ensure_dir(s.volume, s.root, "p", 1, 200).has_value());
    REQUIRE(s.db->evict_coldest(s.volume, 100, 1)->evicted); // p/a
    REQUIRE(s.db->evict_coldest(s.volume, 100, 2)->evicted); // p/b: the ceiling
    CHECK(log_bytes.empty());
    REQUIRE(s.db->evict_coldest(s.volume, 100, 3)->evicted); // q needs a row: p's group is merged

    CHECK(log_bytes == std::vector<std::uintmax_t>{0, 0, 0, 0});
    CHECK(names_left == std::vector<std::string>{"1201", "701", "201", "0"});
    CHECK(parent_rows == std::vector<std::string>{"4", "504", "1004", "1205"}); // 4 from a and b, then the names
    CHECK(s.db->coverage(s.volume)->size() == 2);
}

TEST_CASE("imprint db: only depth-1 rows at the ceiling stops admission and reads capped",
          "[imprint][db][eviction][coalescing]") {
    OpenSeams seams;
    seams.max_coverage_rows = 2;
    Store s{"yuzu_test_imprint_blocked_", seams};
    add_dir_with_files(s, s.root, "x", 1, 10, 2);
    add_dir_with_files(s, s.root, "y", 1, 11, 2);
    add_dir_with_files(s, s.root, "z", 1, 12, 2);
    REQUIRE(s.db->evict_coldest(s.volume, 100, 1)->evicted);
    REQUIRE(s.db->evict_coldest(s.volume, 100, 2)->evicted);

    const auto blocked = s.db->evict_coldest(s.volume, 100, 3);
    REQUIRE(blocked.has_value());
    CHECK(blocked->blocked);
    CHECK_FALSE(blocked->evicted);
    CHECK(s.db->volume(s.volume)->state == VolumeState::capped);
    // Nothing was merged into a volume-root row and z keeps its names.
    CHECK(count_of(s, "SELECT count(*) FROM coverage") == "2");
    CHECK(count_of(s, "SELECT count(*) FROM paths WHERE dir_row = (SELECT dir_row FROM dirs WHERE name='z')") == "2");
}

namespace {

/// Grows the store through the unlimited second connection until it holds `pages` pages.
void fill_to_pages(Store& s, int64_t pages) {
    int next_dir = 0;
    while (s.db->storage_bytes().page_count < pages) {
        fill(s, 1, 100, 3000, 1000, next_dir); // about 200 pages a directory
        ++next_dir;
    }
}

/// Grows the store until SQLite itself refuses the next page, so the file holds exactly `ceiling`
/// pages: the store is full, not merely near its cap. The second connection is given the store's own
/// page limit, then names are added to one directory until it answers SQLITE_FULL.
void fill_until_full(Store& s, int64_t ceiling) {
    fill_to_pages(s, ceiling - 300);
    auto raw = raw_open(s.db_path());
    raw_exec(raw.get(), ("PRAGMA max_page_count=" + std::to_string(ceiling)).c_str());
    raw_exec(raw.get(), "BEGIN IMMEDIATE");
    sqlite3_stmt* stmt = nullptr;
    REQUIRE(sqlite3_prepare_v2(raw.get(),
                               "INSERT INTO paths(file_row, dir_row, name) "
                               "SELECT file_row, dir_row, ?1 FROM paths LIMIT 1",
                               -1, &stmt, nullptr) == SQLITE_OK);
    int rc = SQLITE_DONE;
    for (int i = 0; rc == SQLITE_DONE; ++i) {
        const std::string name = "full" + std::to_string(i);
        sqlite3_bind_text(stmt, 1, name.c_str(), -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt);
        sqlite3_reset(stmt);
    }
    sqlite3_finalize(stmt);
    REQUIRE(rc == SQLITE_FULL);
    raw_exec(raw.get(), "COMMIT");
}

} // namespace

TEST_CASE("imprint db: at the cap with the disk under its floor, eviction and trim still run and "
          "admission stays paused",
          "[imprint][db][budget][eviction]") {
    // The headroom is what lets maintenance run at the cap: a store at the hard page ceiling must
    // still delete, write a coverage row and return pages. SQLITE_FULL here means the headroom is
    // too small, never that this test should be loosened.
    Store s{"yuzu_test_imprint_atcap_"};
    Settings settings;
    settings.budget_bytes = kMinBudgetBytes;
    REQUIRE(s.db->update_settings(change_to(settings)).has_value());
    const auto fence = fence_now(*s.db);
    const int64_t low_disk = settings.free_disk_floor_bytes - 1;
    const int64_t ceiling = *s.db->apply_budget(settings.budget_bytes);
    fill_until_full(s, ceiling);
    REQUIRE(s.db->storage_bytes().page_count == ceiling); // full: SQLite refused the next page

    REQUIRE(*s.db->admit(fence, s.volume, low_disk, 1) == IndexingState::capped);
    const auto used_before = s.db->storage_bytes().data_bytes();

    // Evict until the store is under its admission target again; every call must succeed.
    const int64_t target = admission_target_pages(settings.budget_bytes, 4096);
    for (int i = 0; i < 2000 && s.db->storage_bytes().used_pages() >= target; ++i) {
        const auto r = s.db->evict_coldest(s.volume, 200, 10 + i);
        REQUIRE(r.has_value());
        REQUIRE(r->evicted);
    }
    CHECK(s.db->storage_bytes().data_bytes() < used_before);
    CHECK(s.db->storage_bytes().used_pages() < target);

    // Trim returns the pages eviction freed.
    const int64_t file_before = s.db->storage_bytes().page_count;
    const auto freed = s.db->trim(100000);
    REQUIRE(freed.has_value());
    CHECK(*freed > 0);
    CHECK(s.db->storage_bytes().page_count == file_before - *freed);

    // Below the cap but under the floor: admission is paused, never active.
    CHECK(*s.db->admit(fence, s.volume, low_disk, 2) == IndexingState::paused_low_disk);
    CHECK(*s.db->admit(fence, s.volume, 100 * kGiB, 3) == IndexingState::active);
}

TEST_CASE("imprint db: make_room evicts the coldest directory only while the store reads capped",
          "[imprint][db][budget][eviction]") {
    Store s{"yuzu_test_imprint_make_room_"};
    SettingsChange budget;
    budget.budget_bytes = kMinBudgetBytes; // the smallest workable store: a 16 MiB admission target
    budget.free_disk_floor_bytes = kGiB;
    const auto settings = *s.db->update_settings(budget);
    const int64_t plenty = 100 * kGiB;
    REQUIRE(s.db->apply_budget(settings.budget_bytes).has_value());
    const auto fence = fence_now(*s.db);

    // 40 directories x 100 names of 3000 bytes is past the admission target: the first call evicts
    // the coldest directory, d0.
    fill(s, 40, 100, 3000);
    CHECK(*s.db->make_room(fence, plenty, 200, 5) == MakeRoom::evicted);
    CHECK(count_of(s, "SELECT count(*) FROM coverage WHERE kind = 'evicted'") == "1");
    CHECK(count_of(s, "SELECT count(*) FROM paths WHERE dir_row = (SELECT dir_row FROM dirs WHERE name = 'd0')") ==
          "0");
    CHECK(count_of(s, "SELECT count(*) FROM paths WHERE dir_row = (SELECT dir_row FROM dirs WHERE name = 'd1')") !=
          "0");

    // Admission reads capped, then, call by call, the store gets under the target and admit reads
    // active again with the volume building.
    int calls = 1;
    while (*s.db->admit(fence, s.volume, plenty, 10 + calls) == IndexingState::capped && calls < 2000) {
        CHECK(s.db->volume(s.volume)->state == VolumeState::capped);
        REQUIRE(*s.db->make_room(fence, plenty, 200, 10 + calls) == MakeRoom::evicted);
        ++calls;
    }
    CHECK(*s.db->admit(fence, s.volume, plenty, 3000) == IndexingState::active);
    CHECK(s.db->volume(s.volume)->state == VolumeState::building);
    // Below the target the call evicts nothing and says why.
    const auto names = count_of(s, "SELECT count(*) FROM paths");
    CHECK(*s.db->make_room(fence, plenty, 200, 3001) == MakeRoom::not_capped);
    CHECK(count_of(s, "SELECT count(*) FROM paths") == names);
    // A disk under its floor is not the capped state while the store is under the target.
    CHECK(*s.db->make_room(fence, settings.free_disk_floor_bytes - 1, 200, 3002) == MakeRoom::not_capped);
    CHECK(*s.db->make_room(fence, std::nullopt, 200, 3003) == MakeRoom::not_capped);
    CHECK(count_of(s, "SELECT count(*) FROM paths") == names);
}

TEST_CASE("imprint db: a log that outgrew the budget while the pages fit is checkpointed and nothing is evicted",
          "[imprint][db][budget][eviction]") {
    int64_t extra_log_bytes = kMinBudgetBytes; // on top of the real log: together as large as the budget
    OpenSeams seams;
    seams.wal_bytes = [&](const fs::path& main_file) -> std::optional<int64_t> {
        std::error_code ec;
        const auto size = fs::file_size(fs::path{main_file} += "-wal", ec);
        return (ec ? 0 : static_cast<int64_t>(size)) + extra_log_bytes;
    };
    Store s{"yuzu_test_imprint_make_room_log_", seams};
    SettingsChange budget;
    budget.budget_bytes = kMinBudgetBytes;
    budget.free_disk_floor_bytes = kGiB;
    const auto settings = *s.db->update_settings(budget);
    REQUIRE(s.db->apply_budget(settings.budget_bytes).has_value());
    const auto fence = fence_now(*s.db);
    fill(s, 4, 10, 100); // far under the 16 MiB admission target
    const auto names = count_of(s, "SELECT count(*) FROM paths");
    const int64_t plenty = 100 * kGiB;
    const auto log_file = fs::path{s.db_path()} += "-wal";
    REQUIRE(fs::exists(log_file));
    REQUIRE(fs::file_size(log_file) > 0); // the fill left rows in the log
    REQUIRE(s.db->indexing_state_now(settings, plenty) == IndexingState::capped);
    CHECK(*s.db->make_room(fence, plenty, 200, 5) == MakeRoom::checkpointed);
    CHECK(count_of(s, "SELECT count(*) FROM paths") == names);
    CHECK(count_of(s, "SELECT count(*) FROM coverage WHERE kind = 'evicted'") == "0");
    CHECK(fs::file_size(log_file) == 0); // the log was checkpointed and truncated
    // the log is inside its allowance: the store reads not capped
    extra_log_bytes = 0;
    CHECK(*s.db->make_room(fence, plenty, 200, 6) == MakeRoom::not_capped);
}

TEST_CASE("imprint db: make_room reads the settings stored now, not the ones its caller saw",
          "[imprint][db][budget][eviction]") {
    Store s{"yuzu_test_imprint_make_room_now_"};
    SettingsChange budget;
    budget.budget_bytes = kMinBudgetBytes;
    budget.free_disk_floor_bytes = 0;
    REQUIRE(s.db->update_settings(budget).has_value());
    REQUIRE(s.db->apply_budget(kMinBudgetBytes).has_value());
    const auto fence = fence_now(*s.db);
    fill(s, 40, 100, 3000);
    const auto names = count_of(s, "SELECT count(*) FROM paths");
    REQUIRE(*s.db->admit(fence, s.volume, 100 * kGiB, 1) == IndexingState::capped);

    SECTION("the switch was turned off") {
        SettingsChange off;
        off.enabled = false;
        REQUIRE(s.db->update_settings(off).has_value());
        CHECK(*s.db->make_room(fence, 100 * kGiB, 200, 2) == MakeRoom::stale);
    }
    SECTION("the excluded list changed") {
        SettingsChange list;
        list.excluded_dirs = std::vector<std::string>{host_dir("/srv/x")};
        REQUIRE(s.db->update_settings(list).has_value());
        CHECK(*s.db->make_room(fence, 100 * kGiB, 200, 2) == MakeRoom::stale);
    }
    SECTION("the budget moved under the minimum") {
        SettingsChange lowbudget;
        lowbudget.budget_bytes = kMinBudgetBytes - 1;
        REQUIRE(s.db->update_settings(lowbudget).has_value());
        CHECK(*s.db->make_room(fence, 100 * kGiB, 200, 2) == MakeRoom::stale);
        CHECK(*s.db->make_room(fence_now(*s.db), 100 * kGiB, 200, 2) == MakeRoom::not_capped);
    }
    CHECK(count_of(s, "SELECT count(*) FROM paths") == names);
    CHECK(count_of(s, "SELECT count(*) FROM coverage WHERE kind = 'evicted'") == "0");
}

TEST_CASE("imprint db: make_room with a capped store and nothing indexed evicts nothing",
          "[imprint][db][budget][eviction]") {
    Store s{"yuzu_test_imprint_make_room_none_"};
    SettingsChange budget;
    budget.budget_bytes = kMinBudgetBytes;
    budget.free_disk_floor_bytes = 0;
    REQUIRE(s.db->update_settings(budget).has_value());
    REQUIRE(s.db->apply_budget(kMinBudgetBytes).has_value());
    const auto fence = fence_now(*s.db);
    {
        // Pages that are not entries: the store reads capped with no directory to evict.
        auto raw = raw_open(s.db_path());
        raw_exec(raw.get(), "CREATE TABLE pad(x BLOB)");
        raw_exec(raw.get(), "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 130) "
                            "INSERT INTO pad SELECT zeroblob(131072) FROM n");
    }
    REQUIRE(*s.db->admit(fence, s.volume, 100 * kGiB, 1) == IndexingState::capped);
    CHECK(*s.db->make_room(fence, 100 * kGiB, 200, 2) == MakeRoom::nothing_to_evict);
}

TEST_CASE("imprint db: lowering the budget reports a pending reduction until the file complies",
          "[imprint][db][budget]") {
    Store s{"yuzu_test_imprint_lower_"};
    Settings settings;
    settings.budget_bytes = 256 * kMiB; // roomy while the store fills
    REQUIRE(s.db->apply_budget(settings.budget_bytes).has_value());
    const int64_t small_ceiling = hard_ceiling_pages(kMinBudgetBytes, 4096);
    fill_to_pages(s, small_ceiling + 800); // larger than a 64 MiB budget allows
    CHECK(s.db->indexing_state_now(settings, 100 * kGiB) != IndexingState::budget_reduction_pending);

    settings.budget_bytes = kMinBudgetBytes;
    REQUIRE(s.db->update_settings(change_to(settings)).has_value());
    CHECK(s.db->indexing_state_now(settings, 100 * kGiB) == IndexingState::budget_reduction_pending);
    bool freed_pages = false;
    bool evicted = false;
    int steps = 0;
    for (; steps < 500; ++steps) {
        const auto step = s.db->enforce_budget(300, 500, 100 + steps);
        REQUIRE(step.has_value());
        CHECK_FALSE(step->stuck);
        freed_pages = freed_pages || step->freed_pages > 0;
        evicted = evicted || step->evicted_names > 0;
        if (!step->pending)
            break;
    }
    CHECK(steps < 500);
    CHECK(evicted);
    CHECK(freed_pages);
    CHECK(s.db->storage_bytes().page_count <= small_ceiling);
    CHECK(*s.db->pragma_value("max_page_count") == small_ceiling);
    CHECK(s.db->indexing_state_now(settings, 100 * kGiB) != IndexingState::budget_reduction_pending);
    CHECK_FALSE(s.db->coverage(s.volume)->empty()); // what was evicted is named

    // A budget under the smallest workable store is accepted and reports indexing disabled.
    settings.budget_bytes = kMinBudgetBytes - 1;
    CHECK(s.db->indexing_state_now(settings, 100 * kGiB) == IndexingState::disabled_budget_too_small);

    // A step with nothing over the ceiling changes nothing.
    settings.budget_bytes = 256 * kMiB;
    REQUIRE(s.db->update_settings(change_to(settings)).has_value());
    const auto idle = s.db->enforce_budget(300, 500, 999);
    REQUIRE(idle.has_value());
    CHECK_FALSE(idle->pending);
    CHECK(idle->evicted_names == 0);
    CHECK(idle->freed_pages == 0);
}

TEST_CASE("imprint db: a budget under the minimum stops admission and still trims to it, so at 16 MiB or "
          "less every directory below a volume root is evicted",
          "[imprint][db][budget]") {
    // The wording operators read (docs/imprint.md section 4): the state reads
    // disabled_budget_too_small for every budget under 64 MiB, and eviction still brings the store
    // down to that budget less the 16 MiB log allowance. At 16 MiB or less that ceiling is no
    // pages, so every directory below a volume root goes. `enabled=false` is how to stop indexing
    // and keep the index.
    Store s{"yuzu_test_imprint_undermin_"};
    add_dir_with_files(s, s.root, "x", 1, 10, 3);
    add_dir_with_files(s, s.root, "y", 1, 11, 3);
    const auto names = [&] { return count_of(s, "SELECT count(*) FROM paths"); };
    Settings settings;

    // 40 MiB: under the minimum, so nothing is admitted; the ceiling (24 MiB) holds this store.
    settings.budget_bytes = 40 * kMiB;
    REQUIRE(s.db->update_settings(change_to(settings)).has_value());
    CHECK(s.db->indexing_state_now(settings, 100 * kGiB) == IndexingState::disabled_budget_too_small);
    const auto held = s.db->enforce_budget(300, 500, 1);
    REQUIRE(held.has_value());
    CHECK_FALSE(held->pending);
    CHECK(held->evicted_names == 0);
    CHECK(names() == "6");

    // 16 MiB with the switch off: the state reads off and a step writes nothing.
    settings.budget_bytes = 16 * kMiB;
    settings.enabled = false;
    REQUIRE(s.db->update_settings(change_to(settings)).has_value());
    CHECK(s.db->indexing_state_now(settings, 100 * kGiB) == IndexingState::off);
    const auto off = s.db->enforce_budget(300, 500, 2);
    REQUIRE(off.has_value());
    CHECK_FALSE(off->pending);
    CHECK(names() == "6");

    // 16 MiB with the switch on: every name is evicted, each directory named in coverage, and the
    // state reads disabled_budget_too_small throughout.
    settings.enabled = true;
    REQUIRE(s.db->update_settings(change_to(settings)).has_value());
    CHECK(s.db->indexing_state_now(settings, 100 * kGiB) == IndexingState::disabled_budget_too_small);
    int steps = 0;
    for (; steps < 100; ++steps) {
        const auto step = s.db->enforce_budget(300, 500, 3 + steps);
        REQUIRE(step.has_value());
        if (!step->pending || step->stuck)
            break;
    }
    CHECK(steps < 100);
    CHECK(names() == "0");
    CHECK(count_of(s, "SELECT sum(entries) FROM coverage WHERE kind = 'evicted'") == "6");
    CHECK(s.db->indexing_state_now(settings, 100 * kGiB) == IndexingState::disabled_budget_too_small);
}

namespace {

bool never_stop() { return false; }

struct Snapshot {
    StorageBytes bytes;
    std::string rows;
    bool operator==(const Snapshot& o) const {
        return bytes.page_count == o.bytes.page_count && bytes.freelist_count == o.bytes.freelist_count &&
               bytes.wal_bytes == o.bytes.wal_bytes && rows == o.rows;
    }
};

Snapshot snapshot_of(Store& s) {
    return {s.db->storage_bytes(),
            count_of(s, "SELECT (SELECT count(*) FROM paths) || '/' || (SELECT count(*) FROM files) "
                        "|| '/' || (SELECT count(*) FROM coverage) || '/' || (SELECT count(*) FROM dirs)")};
}

} // namespace

TEST_CASE("imprint tick: with the switch off it performs no write, and on it enforces the budget",
          "[imprint][db][worker]") {
    // Class 17: the plugin honours its own switch. Off, a store that is over its budget is left
    // exactly as found (row counts and storage bytes); on, the same store is trimmed.
    Store s{"yuzu_test_imprint_tick_"};
    StuckLog stuck;
    const int64_t small_ceiling = hard_ceiling_pages(kMinBudgetBytes, 4096);
    REQUIRE(s.db->apply_budget(256 * kMiB).has_value());
    fill_to_pages(s, small_ceiling + 800);
    Settings settings;
    settings.budget_bytes = kMinBudgetBytes;
    settings.enabled = false;
    REQUIRE(s.db->update_settings(change_to(settings)).has_value());

    const Snapshot before = snapshot_of(s);
    CHECK(run_tick(*s.db, never_stop, 100, stuck) == TickOutcome::idle);
    CHECK(run_tick(*s.db, never_stop, 101, stuck) == TickOutcome::idle);
    CHECK(snapshot_of(s) == before);

    settings.enabled = true;
    REQUIRE(s.db->update_settings(change_to(settings)).has_value());
    CHECK(run_tick(*s.db, never_stop, 102, stuck) == TickOutcome::more);
    CHECK_FALSE(snapshot_of(s) == before);
    int ticks = 0;
    while (run_tick(*s.db, never_stop, 103, stuck) == TickOutcome::more && ++ticks < 200) {
    }
    CHECK(ticks < 200);
    CHECK(s.db->storage_bytes().page_count <= small_ceiling);
    CHECK(run_tick(*s.db, never_stop, 104, stuck) == TickOutcome::idle);
}

TEST_CASE("imprint tick: a store stuck over its budget logs on entering, once an hour and on leaving",
          "[imprint][db][worker]") {
    Store s{"yuzu_test_imprint_tick_stuck_"};
    REQUIRE(s.db->apply_budget(256 * kMiB).has_value());
    for (int i = 0; i < 2; ++i) { // names directly in a volume root are never evicted
        FileInfo f;
        f.volume_id = s.volume;
        f.file_id[0] = static_cast<std::uint8_t>(0x90 + i);
        f.incarnation_known = true;
        REQUIRE(s.db->add_path(*s.db->put_file(f), s.root, "rootfile" + std::to_string(i)).has_value());
    }
    Settings tiny;
    tiny.budget_bytes = 1;
    REQUIRE(s.db->update_settings(change_to(tiny)).has_value());

    StuckLog stuck;
    std::string text;
    {
        yuzu::test::LogCapture capture;
        for (int64_t now = 1000; now <= 1000 + 3600; now += 60)
            CHECK(run_tick(*s.db, never_stop, now, stuck) == TickOutcome::idle);
        Settings roomy;
        roomy.budget_bytes = 256 * kMiB;
        REQUIRE(s.db->update_settings(change_to(roomy)).has_value());
        CHECK(run_tick(*s.db, never_stop, 5000, stuck) == TickOutcome::idle);
        CHECK(run_tick(*s.db, never_stop, 5060, stuck) == TickOutcome::idle);
        capture.stop();
        text = capture.text();
    }
    const auto count_of_text = [&text](const std::string& what) {
        std::size_t n = 0;
        for (auto at = text.find(what); at != std::string::npos; at = text.find(what, at + 1))
            ++n;
        return n;
    };
    CHECK(count_of_text("nothing left to evict") == 2);   // on entering, and at the hour
    CHECK(count_of_text("left the over-budget state") == 1); // once, on leaving
}

TEST_CASE("imprint tick: the stuck log answers by state and interval, and a clock behind logs again",
          "[imprint][worker]") {
    StuckLog log;
    using Line = StuckLog::Line;
    CHECK(log.note(false, 10) == Line::none);
    CHECK(log.note(true, 100) == Line::warn);
    CHECK(log.note(true, 100 + kStuckLogIntervalSeconds - 1) == Line::none);
    CHECK(log.note(true, 100 + kStuckLogIntervalSeconds) == Line::warn);
    CHECK(log.note(true, 5) == Line::warn); // the clock reads behind the last line
    CHECK(log.note(false, 6) == Line::cleared);
    CHECK(log.note(false, 7) == Line::none);
}

TEST_CASE("imprint tick: a stop request ends the tick between batches", "[imprint][db][worker]") {
    Store s{"yuzu_test_imprint_tick_stop_"};
    StuckLog stuck;
    const int64_t small_ceiling = hard_ceiling_pages(kMinBudgetBytes, 4096);
    REQUIRE(s.db->apply_budget(256 * kMiB).has_value());
    fill_to_pages(s, small_ceiling + 3000);
    Settings settings;
    settings.budget_bytes = kMinBudgetBytes;
    REQUIRE(s.db->update_settings(change_to(settings)).has_value());

    int checks = 0;
    const auto stop_after_two = [&checks] { return ++checks > 2; };
    CHECK(run_tick(*s.db, stop_after_two, 1, stuck) == TickOutcome::more);
    CHECK(checks == 3); // two batches ran; the third check stopped the tick
}

TEST_CASE("imprint tick: a switch turned off between batches ends the work at once",
          "[imprint][db][worker]") {
    // The tick reads the stored settings for every batch under the lock that runs the batch, so a
    // configure that has answered `off` cannot be followed by another batch of eviction.
    Store s{"yuzu_test_imprint_tick_off_"};
    StuckLog stuck;
    const int64_t small_ceiling = hard_ceiling_pages(kMinBudgetBytes, 4096);
    REQUIRE(s.db->apply_budget(256 * kMiB).has_value());
    fill_to_pages(s, small_ceiling + 3000);
    Settings settings;
    settings.budget_bytes = kMinBudgetBytes;
    REQUIRE(s.db->update_settings(change_to(settings)).has_value());

    int checks = 0;
    std::optional<Snapshot> at_off;
    const auto switch_off_after_the_first_batch = [&] {
        if (++checks == 2) { // between batch 1 and batch 2, as a configure on another thread would land
            SettingsChange off;
            off.enabled = false;
            REQUIRE(s.db->update_settings(off).has_value());
            at_off = snapshot_of(s);
        }
        return false;
    };
    CHECK(run_tick(*s.db, switch_off_after_the_first_batch, 1, stuck) == TickOutcome::idle);
    CHECK(checks == 2);
    REQUIRE(at_off.has_value());
    CHECK(snapshot_of(s) == *at_off); // the second batch found the switch off and wrote nothing
}

TEST_CASE("imprint worker: a stop request returns within the batch in flight",
          "[imprint][db][worker]") {
    // The tick below stands for a batch of eviction: it blocks on a gate the test controls. A stop
    // request must end the thread after that batch and not start another.
    using namespace std::chrono_literals;
    std::counting_semaphore<64> gate{0};
    std::binary_semaphore entered{0};
    std::atomic<int> batches{0};
    MaintenanceWorker worker{
        [&](const TickEnv& env) {
            while (!env.stop_requested()) {
                ++batches;
                entered.release();
                gate.acquire();
            }
            return TickOutcome::idle;
        },
        1h};
    yuzu::test::must_return_within(10s, "the worker enters its first batch", [&] { entered.acquire(); });
    worker.request_stop();
    gate.release(32); // room for many more batches: none may start
    yuzu::test::must_return_within(10s, "the worker joins", [&] { worker.join(); });
    CHECK(batches == 1);
}

TEST_CASE("imprint worker: it ticks at once, again when woken, and the destructor joins",
          "[imprint][db][worker]") {
    using namespace std::chrono_literals;
    std::counting_semaphore<64> ran{0};
    std::atomic<int> ticks{0};
    {
        MaintenanceWorker worker{[&](const TickEnv&) {
                                     ++ticks;
                                     ran.release();
                                     return TickOutcome::idle;
                                 },
                                 1h};
        yuzu::test::must_return_within(10s, "the first tick", [&] { ran.acquire(); });
        worker.wake();
        yuzu::test::must_return_within(10s, "the woken tick", [&] { ran.acquire(); });
        CHECK(ticks == 2);
    } // the destructor signals the thread out of its hour-long wait and joins it
    CHECK(ticks == 2);
}

TEST_CASE("imprint worker: a tick that throws is contained and the worker keeps its place",
          "[imprint][db][worker]") {
    using namespace std::chrono_literals;
    std::counting_semaphore<64> ran{0};
    MaintenanceWorker worker{[&](const TickEnv&) -> TickOutcome {
                                 ran.release();
                                 throw std::runtime_error("injected");
                             },
                             1h};
    yuzu::test::must_return_within(10s, "the throwing tick", [&] { ran.acquire(); });
    worker.wake();
    yuzu::test::must_return_within(10s, "the next tick", [&] { ran.acquire(); });
}

TEST_CASE("imprint worker: a tick that naps for an hour returns as soon as a stop is requested",
          "[imprint][db][worker]") {
    using namespace std::chrono_literals;
    std::binary_semaphore napping{0};
    std::atomic<bool> nap_saw_stop{false};
    MaintenanceWorker worker{[&](const TickEnv& env) {
                                 napping.release();
                                 nap_saw_stop = env.nap(1h);
                                 return TickOutcome::idle;
                             },
                             1h};
    yuzu::test::must_return_within(10s, "the tick starts its nap", [&] { napping.acquire(); });
    worker.request_stop();
    yuzu::test::must_return_within(10s, "the worker joins out of the nap", [&] { worker.join(); });
    CHECK(nap_saw_stop);
}

// ---- answer_snapshot: the one read an imprint.find / imprint.status answer is built from ----

namespace {

Sha256Digest digest_of_byte(unsigned b) {
    Sha256Digest d{};
    d.fill(static_cast<std::uint8_t>(b));
    return d;
}

/// A file of `size` with one name per entry of `names` under the root, held as `state` with the digest `b`
/// (set even for a state that keeps none, to prove a stale digest never matches).
int64_t stored_file(Store& s, uint8_t id, int64_t size, std::vector<std::string> names, unsigned b,
                    const std::string& state = "hashed", int64_t hashed_at = 500) {
    FileInfo f;
    f.volume_id = s.volume;
    f.file_id[0] = id;
    f.incarnation_known = true;
    f.incarnation = 1;
    f.size = size;
    const auto row = *s.db->put_file(f);
    for (const auto& name : names)
        REQUIRE(s.db->add_path(row, s.root, name).has_value());
    auto raw = raw_open(s.db_path());
    const auto sha = digest_of_byte(b);
    std::string hex;
    for (const auto byte : sha)
        hex += std::format("{:02x}", byte);
    raw_exec(raw.get(), std::format("UPDATE files SET hash_state = '{}', sha256 = x'{}', hashed_at = {} "
                                    "WHERE file_row = {}",
                                    state, hex, hashed_at, row)
                            .c_str());
    return row;
}

std::vector<Sha256Digest> asked(std::initializer_list<unsigned> bytes) {
    std::vector<Sha256Digest> out;
    for (const auto b : bytes)
        out.push_back(digest_of_byte(b));
    return out;
}

} // namespace

TEST_CASE("imprint db: a lookup matches only files the store holds as hashed", "[imprint][db][find]") {
    Store s{"yuzu_test_imprint_snapshot_hashed_"};
    const auto hashed = stored_file(s, 1, 10, {"ok"}, 7);
    for (const char* state : {"pending", "unstable", "unreadable", "skipped"})
        stored_file(s, static_cast<uint8_t>(10 + std::string_view{state}.size()), 10, {std::string{"n_"} + state}, 7, state);
    const auto digests = asked({7});
    const auto snap = s.db->answer_snapshot(digests, {.quota = 10});
    REQUIRE(snap.has_value());
    REQUIRE(snap->matches.size() == 1);
    REQUIRE(snap->matches[0].size() == 1);
    CHECK(snap->matches[0][0].file_row == hashed);
    CHECK(snap->matches[0][0].path == "/vol/a/ok");
    CHECK(snap->matches[0][0].size == 10);
    CHECK(snap->matches[0][0].hashed_at == 500);
    CHECK(snap->matches[0][0].volume_id == s.volume);
}

TEST_CASE("imprint db: a file with three names answers three matches in (file row, path row) order, cut one past the quota",
          "[imprint][db][find]") {
    Store s{"yuzu_test_imprint_snapshot_names_"};
    stored_file(s, 1, 5, {"a", "b", "c"}, 3);
    const auto digests = asked({3, 4});
    auto snap = s.db->answer_snapshot(digests, {.quota = 5});
    REQUIRE(snap.has_value());
    REQUIRE(snap->matches.size() == 2);
    REQUIRE(snap->matches[0].size() == 3);
    CHECK(snap->matches[1].empty());
    CHECK(snap->matches[0][0].path == "/vol/a/a");
    CHECK(snap->matches[0][1].path_row > snap->matches[0][0].path_row);
    CHECK(snap->matches[0][2].path == "/vol/a/c");

    snap = s.db->answer_snapshot(digests, {.quota = 2}); // reads quota + 1
    CHECK(snap->matches[0].size() == 3);
    snap = s.db->answer_snapshot(digests, {.quota = 1});
    CHECK(snap->matches[0].size() == 2);
}

TEST_CASE("imprint db: the digest match read is an index scan on files_by_sha256 with no temporary b-tree",
          "[imprint][db][find]") {
    Store s{"yuzu_test_imprint_snapshot_plan_"};
    stored_file(s, 1, 5, {"a"}, 3);
    std::string text = kDigestMatchSql;
    text.replace(text.find("?1"), 2, "x'00'");
    text.replace(text.find("?2"), 2, "5");
    for (auto at = text.find("?3"); at != std::string::npos; at = text.find("?3"))
        text.replace(at, 2, "7");
    text.replace(text.find("?4"), 2, "1");
    const auto plan = explain(s, text.c_str());
    INFO(plan);
    CHECK(plan.find("files_by_sha256") != std::string::npos);
    CHECK(plan.find("TEMP B-TREE") == std::string::npos);
}

TEST_CASE("imprint db: a lookup resumes after a position by keyset, past a file's earlier names and earlier files",
          "[imprint][db][find]") {
    Store s{"yuzu_test_imprint_snapshot_after_"};
    const auto first = stored_file(s, 1, 10, {"a", "b", "c"}, 7);
    const auto second = stored_file(s, 2, 10, {"d", "e"}, 7);
    const auto digests = asked({7});
    const auto all = s.db->answer_snapshot(digests, {.quota = 10});
    REQUIRE(all.has_value());
    REQUIRE(all->matches[0].size() == 5);
    const auto name = [](const DigestMatch& m) { return m.path.substr(m.path.rfind('/') + 1); };

    // after the second name of the first file
    const auto mid = s.db->answer_snapshot(
        digests, {.quota = 10, .after_file = first, .after_path = all->matches[0][1].path_row});
    REQUIRE(mid.has_value());
    REQUIRE(mid->matches[0].size() == 3);
    CHECK(name(mid->matches[0][0]) == "c");
    CHECK(name(mid->matches[0][1]) == "d");
    CHECK(name(mid->matches[0][2]) == "e");

    // after the last name of a file: the next file's names
    const auto next = s.db->answer_snapshot(
        digests, {.quota = 10, .after_file = first, .after_path = all->matches[0][2].path_row});
    REQUIRE(next.has_value());
    REQUIRE(next->matches[0].size() == 2);
    CHECK(next->matches[0][0].file_row == second);

    // after the last name of all: nothing
    const auto end = s.db->answer_snapshot(
        digests, {.quota = 10, .after_file = second, .after_path = all->matches[0][4].path_row});
    REQUIRE(end.has_value());
    CHECK(end->matches[0].empty());
}

TEST_CASE("imprint db: one digest with 450 names is read whole in three requests, each after the last row shown",
          "[imprint][db][find]") {
    Store s{"yuzu_test_imprint_snapshot_450_"};
    std::vector<std::string> names;
    for (int i = 0; i < 450; ++i)
        names.push_back(std::format("n{:03}", i));
    stored_file(s, 1, 10, names, 7);
    std::string digest_hex;
    for (int i = 0; i < 32; ++i)
        digest_hex += "07";
    std::vector<std::string> seen;
    std::string after;
    int requests = 0;
    for (; requests < 10; ++requests) {
        const auto request = parse_find_request(digest_hex, after);
        REQUIRE(request.has_value());
        const auto snapshot = s.db->answer_snapshot(request->digests, answer_read_of(*request));
        const auto answer = answer_find(*request, snapshot, [](const std::string&) { return false; });
        REQUIRE_FALSE(answer.failed);
        std::string last_at;
        bool more = false;
        for (const auto& row : answer.rows) {
            if (row.rfind("match|", 0) != 0)
                continue;
            const auto parts = detail::split_fields(row);
            REQUIRE(parts.size() == 10);
            seen.push_back(std::string{parts[2]});
            last_at = std::string{parts[7].substr(3)};
            more = parts[9] == "more=1";
        }
        if (!more)
            break;
        after = last_at;
    }
    CHECK(requests == 2); // the third request is the last: no row of it carries more
    REQUIRE(seen.size() == 450);
    for (std::size_t i = 0; i < seen.size(); ++i)
        CHECK(seen[i] == std::format("/vol/a/n{:03}", i));
}

TEST_CASE("imprint db: the snapshot names each scope a walk met an operator exclusion at, once, when asked",
          "[imprint][db][find]") {
    Store s{"yuzu_test_imprint_snapshot_seen_"};
    const auto second = *s.db->upsert_volume("vol-b", "/vol/b", "ext4", false, 1);
    REQUIRE(s.db->record_coverage(s.volume, "/vol/a/skip", CoverageKind::excluded, "operator_excluded", 1, 10).has_value());
    REQUIRE(s.db->record_coverage(second, "/vol/a/skip", CoverageKind::excluded, "operator_excluded", 1, 10).has_value());
    REQUIRE(s.db->record_coverage(second, "/vol/b", CoverageKind::excluded, "operator_excluded", 1, 10).has_value());
    // other rows are not an exclusion the operator named
    REQUIRE(s.db->record_coverage(s.volume, "/vol/a/net", CoverageKind::excluded, "network_mount", 1, 10).has_value());
    REQUIRE(s.db->record_coverage(s.volume, "/vol/a/bad", CoverageKind::failed, "operator_excluded", 1, 10).has_value());
    const auto digests = asked({1});

    const auto without = s.db->answer_snapshot(digests, {.quota = 1});
    REQUIRE(without.has_value());
    CHECK(without->seen_exclusions.empty());

    const auto asked_for = s.db->answer_snapshot(digests, {.quota = 1, .seen_exclusions = true});
    REQUIRE(asked_for.has_value());
    CHECK(asked_for->seen_exclusions == std::vector<std::string>{"/vol/a/skip", "/vol/b"});
}

TEST_CASE("imprint db: the snapshot's volumes, facts, remainder and settings equal the separate reads",
          "[imprint][db][find]") {
    Store s{"yuzu_test_imprint_snapshot_facts_"};
    REQUIRE(s.db->set_volume_state(s.volume, VolumeState::current, 100).has_value());
    REQUIRE(s.db->record_coverage(s.volume, "/vol/a/x", CoverageKind::failed, "walk_stalled", 3, 10).has_value());
    REQUIRE(s.db->record_coverage(s.volume, "/vol/a/y", CoverageKind::evicted, "", 4, 10).has_value());
    stored_file(s, 1, 5, {"p"}, 1, "pending");
    const auto settings_change = [] {
        SettingsChange c;
        c.excluded_dirs = std::vector<std::string>{host_dir("/zzz")};
        return c;
    }();
    REQUIRE(s.db->update_settings(settings_change).has_value());

    const auto snap = s.db->answer_snapshot({}, {.quota = 1});
    REQUIRE(snap.has_value());
    const auto volumes = *s.db->volumes();
    REQUIRE(snap->volumes.size() == volumes.size());
    CHECK(snap->volumes[0].mount_path == volumes[0].mount_path);
    CHECK(snap->volumes[0].state == VolumeState::current);
    REQUIRE(snap->remainders.size() == 1);
    CHECK(snap->remainders[0].total == 2);
    const auto stored = *s.db->coverage(s.volume);
    REQUIRE(snap->remainders[0].rows.size() == stored.size());
    CHECK(snap->remainders[0].rows[0].scope_path == stored[0].scope_path);
    const auto facts = *s.db->device_facts();
    CHECK(snap->facts.counted == facts.counted);
    CHECK(snap->facts.volumes == facts.volumes);
    const auto fenced = *s.db->fenced_settings();
    CHECK(snap->settings == fenced.settings);
    CHECK(snap->fence.policy == fenced.fence.policy);
    CHECK(snap->fence.generation == fenced.fence.generation);
}

TEST_CASE("imprint db: a volume's stored remainder is read one past what an answer states, with its count",
          "[imprint][db][find]") {
    Store s{"yuzu_test_imprint_snapshot_remainder_"};
    REQUIRE(s.db->set_volume_state(s.volume, VolumeState::current, 100).has_value());
    for (int i = 0; i < 30; ++i)
        REQUIRE(s.db->record_coverage(s.volume, std::format("/vol/a/d{:02}", i), CoverageKind::failed, "walk_stalled",
                                      1, 10)
                    .has_value());
    const auto snap = s.db->answer_snapshot({}, {.quota = 1});
    REQUIRE(snap.has_value());
    CHECK(snap->remainders[0].rows.size() == kStoredRemainderRows);
    CHECK(snap->remainders[0].total == 30);
}

TEST_CASE("imprint db: a store that cannot be read answers an error, never an empty snapshot", "[imprint][db][find]") {
    Store s{"yuzu_test_imprint_snapshot_stop_"};
    s.db->request_stop();
    const auto snap = s.db->answer_snapshot(asked({1}), {.quota = 1});
    REQUIRE_FALSE(snap.has_value());
    CHECK(snap.error().find("refused") != std::string::npos);
}

TEST_CASE("imprint db: a change position is stored with the pass or the sync that captured it",
          "[imprint][db][notify]") {
    ScratchDir dir{"yuzu_test_imprint_position_"};
    const auto path = dir.path / "imprint.db";
    const std::string zeroes(17, '\0'); // every byte zero is a position like any other
    int64_t id = 0;
    {
        auto db = ImprintDb::open(path);
        REQUIRE(db.has_value());
        id = *(*db)->upsert_volume("vol-a", "/vol/a", "ext4", false, 1);
        const auto stale = fence_now(**db);
        SettingsChange list;
        list.excluded_dirs = std::vector<std::string>{host_dir("/srv/x")};
        REQUIRE((*db)->update_settings(list).has_value());
        CHECK_FALSE((*db)->volume(id)->notify_position_set);

        // A stale fence stores neither the pass nor the position.
        CHECK(*(*db)->begin_pass(stale, id, "ident", 10, zeroes) == FencedWrite::stale);
        CHECK_FALSE((*db)->volume(id)->notify_position_set);
        CHECK_FALSE((*db)->progress(id)->has_value());

        const auto fence = fence_now(**db);
        REQUIRE(*(*db)->begin_pass(fence, id, "ident", 10, zeroes) == FencedWrite::stored);
        CHECK((*db)->volume(id)->notify_position_set);
        CHECK((*db)->volume(id)->notify_position == zeroes);
        CHECK((**(*db)->progress(id)).pass == 1);
        // A pass begun with no position leaves the stored one.
        REQUIRE(*(*db)->begin_pass(fence, id, "ident", 20) == FencedWrite::stored);
        CHECK((*db)->volume(id)->notify_position == zeroes);
    }
    auto db = ImprintDb::open(path);
    REQUIRE(db.has_value());
    CHECK((*db)->volumes()->front().notify_position == zeroes); // survives a reopen

    VolumeSync sync;
    sync.volume_key = "vol-a";
    sync.mount_path = "/vol/a";
    sync.fs_type = "ext4";
    sync.notify_position = "p2";
    REQUIRE((*db)->apply_volume_sync(fence_now(**db), sync, 30).has_value());
    CHECK((*db)->volume(id)->notify_position == "p2");
    sync.notify_position = "";
    REQUIRE((*db)->apply_volume_sync(fence_now(**db), sync, 31).has_value());
    CHECK_FALSE((*db)->volume(id)->notify_position_set);
    CHECK((*db)->volume(id)->notify_position.empty());
}

TEST_CASE("imprint db: a notification gap is a row only a later clean pass retires",
          "[imprint][db][notify]") {
    Store s{"yuzu_test_imprint_notify_gap_"};
    const auto fence = fence_now(*s.db);
    const auto walk = [&](int64_t pass, const NotifyWrite* notify = nullptr) {
        auto at = position(fence, "");
        at.phase = BaselinePhase::enumerated;
        at.pass = pass;
        return *s.db->apply_enumeration(fence, s.volume, {}, {}, at, 100 * pass, {}, {}, {}, notify);
    };
    const auto gap_rows = [&] {
        return count_of(s, "SELECT group_concat(reason || ' p' || pass) FROM coverage");
    };
    REQUIRE(*s.db->begin_pass(fence, s.volume, "ident", 5, "at") == FencedWrite::stored);
    CHECK(walk(1) == EnumerationStore::stored); // the baseline ends
    REQUIRE(*s.db->begin_pass(fence, s.volume, "ident", 10, "at") == FencedWrite::stored);
    CHECK(walk(2) == EnumerationStore::stored);
    CHECK(s.db->volume(s.volume)->state == VolumeState::current);

    REQUIRE(*s.db->record_notify_gap(fence, s.volume, "/vol/a", 150) == FencedWrite::stored);
    CHECK(gap_rows() == "notify_gap p2");
    CHECK(s.db->volume(s.volume)->state == VolumeState::reconciling);
    CHECK_FALSE(s.db->volume(s.volume)->notify_position_set);

    // The end of the pass it was stamped with keeps it, and a change batch ends no pass at all.
    CHECK(walk(2) == EnumerationStore::stored);
    CHECK(gap_rows() == "notify_gap p2");
    REQUIRE(*s.db->begin_pass(fence, s.volume, "ident", 250, "again") == FencedWrite::stored);
    const auto reconciled = s.db->volume(s.volume)->last_reconcile_at;
    const NotifyWrite batch{"next"};
    CHECK(walk(3, &batch) == EnumerationStore::stored);
    CHECK(gap_rows() == "notify_gap p2");
    CHECK(s.db->volume(s.volume)->notify_position == "next");
    CHECK(s.db->volume(s.volume)->last_reconcile_at == reconciled);

    CHECK(walk(3) == EnumerationStore::stored);
    CHECK(gap_rows().empty());
    CHECK(s.db->volume(s.volume)->state == VolumeState::current);
}

TEST_CASE("imprint db: a refused change batch write keeps the position, the entries and the counts",
          "[imprint][db][notify]") {
    Store s{"yuzu_test_imprint_notify_refused_"};
    const auto stale = fence_now(*s.db);
    SettingsChange list;
    list.excluded_dirs = std::vector<std::string>{host_dir("/srv/x")};
    REQUIRE(s.db->update_settings(list).has_value());
    const auto fence = fence_now(*s.db);
    REQUIRE(*s.db->begin_pass(fence, s.volume, "ident", 5, "at") == FencedWrite::stored);
    const std::vector<CoverageNote> counts{{"d", CoverageKind::failed, "entry_unreadable", 3}};
    REQUIRE(*s.db->apply_enumeration(fence, s.volume, std::vector{enumerated("d", "a", 1, 1)}, counts,
                                     position(fence, "p1"), 10) == EnumerationStore::stored);
    const auto held = [&] {
        return s.db->volume(s.volume)->notify_position + " " +
               count_of(s, "SELECT group_concat(name) FROM paths") + " " +
               count_of(s, "SELECT group_concat(entries) FROM coverage");
    };
    REQUIRE(held() == "at a 3");
    // A batch that would remove the name, drop the count and move the position.
    const auto removals = s.db->absent_in_range(s.volume, "d", {}, {}, 10);
    REQUIRE(removals.has_value());
    REQUIRE(removals->size() == 1);
    const std::vector<std::string> listed{"d"};
    const NotifyWrite batch{"next"};
    const auto write = [&](const WriteFence& under, std::span<const EnumeratedFile> entries) {
        return *s.db->apply_enumeration(under, s.volume, entries, {}, position(under, "p2"), 20, *removals, {},
                                        listed, &batch);
    };

    SECTION("a fence the settings have passed") {
        CHECK(write(stale, {}) == EnumerationStore::stale);
    }
    SECTION("a full store") {
        REQUIRE(s.db->apply_budget(kMiB).has_value());
        std::vector<EnumeratedFile> many;
        for (int i = 0; i < 400; ++i)
            many.push_back(enumerated("big/" + std::string(200, 'x') + std::to_string(i), std::string(240, 'n'),
                                      static_cast<uint8_t>(i % 200 + 10), i + 1));
        CHECK(write(fence, many) == EnumerationStore::no_space);
    }
    CHECK(held() == "at a 3");
}

TEST_CASE("imprint db: held names stay until their removal or their drop, and a gap's write deletes none",
          "[imprint][db][notify]") {
    Store s{"yuzu_test_imprint_held_names_"};
    const auto stale = fence_now(*s.db);
    SettingsChange list;
    list.excluded_dirs = std::vector<std::string>{host_dir("/srv/x")};
    REQUIRE(s.db->update_settings(list).has_value());
    const auto fence = fence_now(*s.db);
    REQUIRE(*s.db->apply_enumeration(fence, s.volume,
                                     std::vector{enumerated("d", "a", 1, 1), enumerated("d", "b", 2, 1),
                                                 enumerated("d/e", "c", 3, 1)},
                                     {}, position(fence, "c"), 10) == EnumerationStore::stored);
    const auto absent = *s.db->absent_in_range(s.volume, "d", {}, {}, 10);
    REQUIRE(absent.size() == 3); // the names a and b, then the directory e
    const auto hold = [&](const std::vector<AbsentName>& names, int64_t listing) {
        NotifyWrite write;
        write.hold_for = listing;
        REQUIRE(*s.db->apply_enumeration(fence, s.volume, {}, {}, position(fence, "c"), 20, names, {}, {}, &write) ==
                EnumerationStore::stored);
    };
    hold({absent[0]}, 0);
    hold({absent[1], absent[2]}, 1);
    hold({absent[0]}, 1); // held already: it stays the first listing's
    CHECK(*s.db->entry_count() == 3); // holding removes nothing
    CHECK(s.db->held_names(s.volume, 10)->size() == 3);
    CHECK(s.db->held_names(s.volume, 2)->size() == 2);
    CHECK(s.db->absent_in_range(s.volume, "d", {}, {}, 10, true)->empty());
    CHECK(s.db->absent_in_range(s.volume, "d", {}, {}, 10)->size() == 3); // the walk skips none

    CHECK(s.db->drop_held(stale, s.volume, 10, 1)->stale);
    CHECK(s.db->drop_held(fence, s.volume, 10, 1)->removed == 2);
    const auto left = *s.db->held_names(s.volume, 10);
    REQUIRE(left.size() == 1);
    CHECK(left[0].name == "a");
    const NotifyWrite apply{"p"};
    REQUIRE(*s.db->apply_enumeration(fence, s.volume, {}, {}, position(fence, "c"), 30, left, {}, {}, &apply) ==
            EnumerationStore::stored);
    CHECK(*s.db->entry_count() == 2);
    CHECK(s.db->held_names(s.volume, 10)->empty());
    CHECK(s.db->volume(s.volume)->notify_position == "p");

    hold({absent[1]}, 0);
    REQUIRE(*s.db->record_notify_gap(fence, s.volume, "/srv", 40) == FencedWrite::stored);
    CHECK(s.db->held_names(s.volume, 10)->size() == 1); // the gap's write deletes none: the drop does
    CHECK(s.db->drop_held(fence, s.volume, 10)->done);
    CHECK(s.db->held_names(s.volume, 10)->empty());
}

TEST_CASE("imprint db: a write replaces the counts of each directory it names as listed, and no other",
          "[imprint][db][notify]") {
    Store s{"yuzu_test_imprint_notify_counts_"};
    const auto fence = fence_now(*s.db);
    const auto write = [&](std::vector<CoverageNote> notes, const std::vector<std::string>& listed,
                           const NotifyWrite* notify) {
        return *s.db->apply_enumeration(fence, s.volume, {}, notes, position(fence, "c"), 100, {}, {}, listed, notify);
    };
    CHECK(write({{"d", CoverageKind::failed, "entry_unreadable", 3}, {"d/e", CoverageKind::failed, "entry_unreadable", 5}},
                {}, nullptr) == EnumerationStore::stored);
    const NotifyWrite batch{};
    CHECK(write({{"d", CoverageKind::failed, "entry_unreadable", 2}}, {"d"}, &batch) == EnumerationStore::stored);
    CHECK(count_of(s, "SELECT group_concat(scope_path || '=' || entries) FROM (SELECT * FROM coverage "
                      "ORDER BY scope_path)") == "d=2,d/e=5");
    CHECK_FALSE(s.db->volume(s.volume)->notify_position_set); // an empty position leaves the stored one
}
