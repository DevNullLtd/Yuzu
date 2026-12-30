/**
 * test_certificates_keystore_misc.cpp -- the NSS cert9 reader of the certificates `scan` action
 * (certificates_keystore_nss.hpp) and the formats that are recognised by name and never read.
 *
 * THE ORACLE for cert9 is a database written by NSS 3.134's own certutil and pk12util
 * (tests/unit/certificates_keystore_fixtures.hpp, kCert9). The trust mapping the reader applies was measured with
 * `certutil -M` against that tool, not assumed. The key database (key4.db) is not committed, not read, and a
 * reader that selected a key row would find none to fail on: the lexical gate names that rule.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - cert9: a certificate or nickname not read, a trust flag mapped wrongly, a trust record joined to the wrong
 *    certificate, or a WAL-mode header read as a clean file fails [cert9].
 *  - bounds: a corrupt or cut image that reads as complete, a stop predicate that is not asked, more
 *    certificates (or trust rows) than the cap that are delivered or dropped silently, a view or a computed value
 *    that makes the reader retain more than the image's own size, or an ORDER BY back in the data query (its plan
 *    would hold a temporary sorter) fails [cert9][bounds].
 *  - recognised: a name that is parsed instead of reported, or an SST file read as certificates, fails
 *    [unsupported].
 */

#include <catch2/catch_test_macros.hpp>

#include "certificates_keystore_nss.hpp"
#include "certificates_scan.hpp"
#include "cert_budget_shims.hpp"

#include "certificates_keystore_fixtures.hpp"

#include <sqlite3.h>

#include <algorithm>
#include <atomic>
#include <map>
#include <string>
#include <vector>

namespace ks = yuzu::certificates_keystore;
namespace cd = yuzu::certificates_discover;
namespace sc = yuzu::shared::cert;
namespace scan = yuzu::certificates_scan;
namespace fx = yuzu::test::certkeystore;

namespace {

std::string sha_of(const cd::FileObject& o) {
    return sc::object_id({o.der.data(), o.der.size()});
}

std::string prop(const cd::FileObject& o, std::string_view key) {
    const auto it = std::ranges::find_if(o.props, [&](const sc::Prop& p) { return p.key == key; });
    return it == o.props.end() ? std::string("<none>") : it->value;
}

bool has_gap(const cd::ParsedFile& f, std::string_view reason) {
    return std::ranges::any_of(f.gaps, [&](const cd::SourceStatus& g) { return g.state == cd::CoverageState::partial && g.reason.view() == reason; });
}

const std::string& cert9() {
    static const std::string bytes = fx::kCert9;
    return bytes;
}

/// A SQLite image built from `sql` (test code only): a small hostile or honest nssPublic made in memory, never a file.
std::string image_of(const char* sql) {
    sqlite3* db = nullptr;
    REQUIRE(sqlite3_open(":memory:", &db) == SQLITE_OK);
    REQUIRE(sqlite3_exec(db, sql, nullptr, nullptr, nullptr) == SQLITE_OK);
    sqlite3_int64 size = 0;
    unsigned char* image = sqlite3_serialize(db, "main", &size, 0);
    REQUIRE(image != nullptr);
    std::string out(reinterpret_cast<char*>(image), static_cast<std::size_t>(size));
    sqlite3_free(image);
    sqlite3_close(db);
    return out;
}

/// The EXPLAIN QUERY PLAN detail lines of `query` over the database `schema` makes (test code only: in memory).
std::string plan_of(const std::string& schema, const std::string& query) {
    sqlite3* db = nullptr;
    REQUIRE(sqlite3_open(":memory:", &db) == SQLITE_OK);
    REQUIRE(sqlite3_exec(db, schema.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK);
    sqlite3_stmt* st = nullptr;
    REQUIRE(sqlite3_prepare_v2(db, ("EXPLAIN QUERY PLAN " + query).c_str(), -1, &st, nullptr) == SQLITE_OK);
    std::string plan;
    while (sqlite3_step(st) == SQLITE_ROW) {
        const auto* detail = reinterpret_cast<const char*>(sqlite3_column_text(st, 3));
        plan += (detail != nullptr ? detail : "") + std::string("\n");
    }
    sqlite3_finalize(st);
    sqlite3_close(db);
    return plan;
}

/// The columns the reader selects; a11 is the certificate value, a0 the class (1 certificate, 0x0b trust).
constexpr const char* kNssPublic =
    "CREATE TABLE nssPublic (id INTEGER PRIMARY KEY, a0 BLOB, a3 BLOB, a11 BLOB, a81 BLOB, a82 BLOB, "
    "a62c BLOB, a62d BLOB, a62e BLOB, a62f BLOB); ";

/// `n` certificate rows with a tiny value each.
std::string certificate_rows(int n) {
    return std::string(kNssPublic) +
           "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < " + std::to_string(n) +
           ") INSERT INTO nssPublic SELECT i, x'00000001', x'6e', x'3003020100', x'aa', x'bb', NULL, NULL, NULL, NULL FROM n;";
}

// A virtual-table module that only counts its connects, loaded into every connection opened while the guard lives.
std::atomic<int> g_vtab_connects{0};

int counting_connect(sqlite3* db, void*, int, const char* const*, sqlite3_vtab** out, char**) {
    ++g_vtab_connects;
    const int rc = sqlite3_declare_vtab(db, "CREATE TABLE x (id, a0, a3, a11, a81, a82, a62c, a62d, a62e, a62f)");
    if (rc == SQLITE_OK)
        *out = new sqlite3_vtab{};
    return rc;
}

const sqlite3_module kCountingModule = [] {
    sqlite3_module m{};
    m.xCreate = counting_connect;
    m.xConnect = counting_connect;
    m.xBestIndex = [](sqlite3_vtab*, sqlite3_index_info*) { return SQLITE_OK; };
    m.xDisconnect = [](sqlite3_vtab* t) {
        delete t;
        return SQLITE_OK;
    };
    m.xDestroy = m.xDisconnect;
    m.xOpen = [](sqlite3_vtab*, sqlite3_vtab_cursor** out) {
        *out = new sqlite3_vtab_cursor{};
        return SQLITE_OK;
    };
    m.xClose = [](sqlite3_vtab_cursor* c) {
        delete c;
        return SQLITE_OK;
    };
    m.xFilter = [](sqlite3_vtab_cursor*, int, const char*, int, sqlite3_value**) { return SQLITE_OK; };
    m.xNext = [](sqlite3_vtab_cursor*) { return SQLITE_OK; };
    m.xEof = [](sqlite3_vtab_cursor*) { return 1; };
    m.xColumn = [](sqlite3_vtab_cursor*, sqlite3_context*, int) { return SQLITE_OK; };
    m.xRowid = [](sqlite3_vtab_cursor*, sqlite3_int64* id) {
        *id = 0;
        return SQLITE_OK;
    };
    return m;
}();

int load_counting_module(sqlite3* db, char**, const sqlite3_api_routines*) {
    return sqlite3_create_module(db, "yz_counting", &kCountingModule, nullptr);
}

struct CountingModuleLoaded {
    CountingModuleLoaded() { sqlite3_auto_extension(reinterpret_cast<void (*)()>(load_counting_module)); }
    ~CountingModuleLoaded() { sqlite3_cancel_auto_extension(reinterpret_cast<void (*)()>(load_counting_module)); }
    CountingModuleLoaded(const CountingModuleLoaded&) = delete;
    CountingModuleLoaded& operator=(const CountingModuleLoaded&) = delete;
};

} // namespace

TEST_CASE("cert9: a virtual table named nssPublic is never connected", "[certificates_keystore][cert9][bounds]") {
    const CountingModuleLoaded loaded;
    const std::string virt = image_of("CREATE VIRTUAL TABLE nssPublic USING yz_counting");
    // the control for the counter: a statement prepared without the refusal does connect the module
    g_vtab_connects = 0;
    CHECK(plan_of("CREATE VIRTUAL TABLE nssPublic USING yz_counting", std::string(ks::kNssDataQuery)).size() > 0);
    CHECK(g_vtab_connects > 0);
    g_vtab_connects = 0;
    const auto got = ks::read_cert9(virt, sc::kMaxCertsPerSource);
    REQUIRE(got.has_value());
    CHECK(got->end == ks::NssEnd::unreadable);
    CHECK(got->certs.empty());
    CHECK(g_vtab_connects == 0);
    // the control: the same column names as an ordinary table read
    const std::string plain = certificate_rows(1);
    const auto ok = ks::read_cert9(image_of(plain.c_str()), sc::kMaxCertsPerSource);
    REQUIRE(ok.has_value());
    CHECK(ok->end == ks::NssEnd::complete);
    CHECK(ok->certs.size() == 1);
}

TEST_CASE("cert9: the certificates, their nicknames and the trust flags of a database written by NSS", "[certificates_keystore][cert9]") {
    std::string bytes = cert9();
    const auto got = scan::parse_scan_file("cert9.db", bytes);
    REQUIRE(got.objects.size() == 3);
    CHECK(got.gaps.empty());
    std::map<std::string, const cd::FileObject*> by_sha;
    for (const cd::FileObject& o : got.objects) {
        by_sha[sha_of(o)] = &o;
        CHECK(prop(o, "container.format") == "cert9");
        CHECK(o.key_association == "unknown"); // the key database is not read: no answer, not "none"
    }
    REQUIRE(by_sha.contains(fx::kCa2Sha256));
    REQUIRE(by_sha.contains(fx::kCa3Sha256));
    REQUIRE(by_sha.contains(fx::kLeaf4Sha256));
    CHECK(by_sha[fx::kCa2Sha256]->alias == "ca2");
    CHECK(prop(*by_sha[fx::kCa2Sha256], "nss.trust") == "CT,C,C");
    CHECK(by_sha[fx::kCa3Sha256]->alias == "ca3");
    CHECK(prop(*by_sha[fx::kCa3Sha256], "nss.trust") == "C,,");
    CHECK(by_sha[fx::kLeaf4Sha256]->alias == "server");
    CHECK(prop(*by_sha[fx::kLeaf4Sha256], "nss.trust") == "<none>"); // no trust record: no flags, never a guess
}

TEST_CASE("cert9: the trust values certutil wrote map to its flag letters", "[certificates_keystore][cert9]") {
    // measured with `certutil -M -t` on NSS 3.134: the four columns server, client, code signing, e-mail
    namespace d = ks::nss_detail;
    CHECK(d::trust_flags(2, 2, 2, 2) == "CT,C,C"); // CT,C,C
    CHECK(d::trust_flags(2, 4, 4, 4) == "C,,");    // C,,
    CHECK(d::trust_flags(4, 2, 4, 4) == "T,,");    // T,,
    CHECK(d::trust_flags(4, 4, 4, 2) == ",C,");    // ,C,
    CHECK(d::trust_flags(4, 4, 2, 4) == ",,C");    // ,,C
    CHECK(d::trust_flags(1, 1, 1, 1) == "P,P,P");  // P,P,P
    CHECK(d::trust_flags(3, 3, 3, 3) == "p,p,p");  // p,p,p
    CHECK(d::trust_flags(4, 4, 4, 4) == ",,");     // no trust
}

TEST_CASE("cert9: a WAL-mode header is partial, whatever SQLite then reads of the image", "[certificates_keystore][cert9][bounds]") {
    // the control: the untouched file says rollback mode and is clean
    std::string clean = cert9();
    CHECK_FALSE(ks::read_cert9(clean, sc::kMaxCertsPerSource)->wal_mode);
    CHECK_FALSE(has_gap(scan::parse_scan_file("cert9.db", clean), "format_unsupported"));
    std::string bytes = cert9();
    bytes[18] = 2; // file format write version: WAL
    bytes[19] = 2; // file format read version: WAL
    const auto read = ks::read_cert9(bytes, sc::kMaxCertsPerSource);
    REQUIRE(read.has_value());
    CHECK(read->wal_mode);
    const auto got = scan::parse_scan_file("cert9.db", bytes);
    CHECK(has_gap(got, "format_unsupported")); // never a clean answer: the log may hold what the image does not
    CHECK(got.objects.size() == read->certs.size()); // what the reader delivered, no more and no fewer
}

TEST_CASE("cert9: a cut image is a gap, never a clean answer", "[certificates_keystore][cert9][bounds]") {
    const std::string& whole = cert9();
    const auto whole_read = ks::read_cert9(whole, sc::kMaxCertsPerSource);
    REQUIRE(whole_read.has_value());
    CHECK(whole_read->end == ks::NssEnd::complete); // the control
    for (const std::size_t cut : {whole.size() / 2, whole.size() * 3 / 4, whole.size() - 512}) {
        const auto got = ks::read_cert9(std::string_view(whole).substr(0, cut), sc::kMaxCertsPerSource);
        CHECK((!got.has_value() || got->end != ks::NssEnd::complete)); // refused outright, or not complete: never clean
    }
}

TEST_CASE("cert9: the stop predicate ends the read and what was read is kept", "[certificates_keystore][cert9][bounds]") {
    const std::string& whole = cert9();
    // the control: no stop, everything
    CHECK(ks::read_cert9(whole, sc::kMaxCertsPerSource)->certs.size() == 3);
    // stop from the start: nothing is read, and the answer says it was stopped
    const auto at_once = ks::read_cert9(whole, sc::kMaxCertsPerSource, [] { return true; });
    REQUIRE(at_once.has_value());
    CHECK(at_once->end == ks::NssEnd::stopped);
    CHECK(at_once->certs.empty());
    // stop after one row: that row is kept
    int asked = 0;
    const auto partway = ks::read_cert9(whole, sc::kMaxCertsPerSource, [&] { return ++asked > 2; });
    REQUIRE(partway.has_value());
    CHECK(partway->end == ks::NssEnd::stopped);
    CHECK(partway->certs.size() < 3);
    // a predicate that throws is a stop, never an escape from the C callback
    const auto thrown = ks::read_cert9(whole, sc::kMaxCertsPerSource, []() -> bool { throw 1; });
    REQUIRE(thrown.has_value());
    CHECK(thrown->end == ks::NssEnd::stopped);
}

TEST_CASE("cert9: the read budget's stop is the scan's deadline_exceeded, with the rows read so far kept",
          "[certificates_keystore][cert9][bounds][budget]") {
    const std::string& whole = cert9();
    const auto reasons = [](const cd::ParsedFile& f) {
        std::vector<std::string> out;
        for (const cd::SourceStatus& g : f.gaps)
            out.push_back(std::string(sc::token(g.state)) + "|" + std::string(g.reason.view()));
        return out;
    };
    // the control: no stop reads the three rows and says nothing
    const auto whole_file = scan::parse_scan_file("cert9.db", whole);
    CHECK(whole_file.objects.size() == 3);
    CHECK(whole_file.gaps.empty());
    // a stop from the start reads nothing, and the reason is the budget's, not a read fault
    const auto at_once = scan::parse_scan_file("cert9.db", whole, [] { return true; });
    CHECK(at_once.objects.empty());
    CHECK(reasons(at_once) == std::vector<std::string>{"partial|deadline_exceeded"});
    // a stop after the second ask keeps the rows already read
    int asked = 0;
    const auto partway = scan::parse_scan_file("cert9.db", whole, [&] { return ++asked > 2; });
    CHECK(partway.objects.size() < 3);
    CHECK(reasons(partway) == std::vector<std::string>{"partial|deadline_exceeded"});
    // the cap is the budget's one cap on objects: its refusal names resource_exhausted and no other reason
    auto budget = sc::budget_with_cap(2);
    yuzu::shared::SecretBytes scratch;
    const auto capped = scan::parse_scan_file("cert9.db", whole, budget, scratch, nullptr);
    CHECK(capped.objects.size() == 2);
    CHECK(reasons(capped) == std::vector<std::string>{"partial|resource_exhausted"});
}

TEST_CASE("cert9: the reader's own time limit under a live budget is resource_exhausted, never deadline_exceeded",
          "[certificates_keystore][cert9][bounds][budget]") {
    // no time of its own: the read is cut before its first row and the action's budget is still ok
    auto budget = sc::budget_with_cap(sc::kMaxCertsPerSource);
    const auto got = ks::read_cert9(cert9(), budget, std::chrono::seconds{0});
    REQUIRE(got.has_value());
    CHECK(got->end == ks::NssEnd::stopped);
    CHECK(got->certs.empty());
    CHECK(budget.ok());
    // so the file's gap is a limit's, which the slice driver delivers at once and never retries
    const auto gap_reasons = [](ks::NssEnd end, bool budget_ok) {
        cd::ParsedFile out;
        scan::detail::gap_of_end(out, end, budget_ok);
        std::vector<std::string> reasons;
        for (const cd::SourceStatus& g : out.gaps) {
            CHECK(g.state == cd::CoverageState::partial);
            reasons.emplace_back(g.reason.view());
        }
        return reasons;
    };
    CHECK(gap_reasons(ks::NssEnd::stopped, true) == std::vector<std::string>{"resource_exhausted"});
    CHECK(gap_reasons(ks::NssEnd::stopped, false).empty()); // a halted budget names its own reason
    CHECK(gap_reasons(ks::NssEnd::complete, true).empty());
    CHECK(gap_reasons(ks::NssEnd::over_cap, true) == std::vector<std::string>{"resource_exhausted"});
    CHECK(gap_reasons(ks::NssEnd::unreadable, true) == std::vector<std::string>{"unreadable_file"});
}

TEST_CASE("cert9: more certificates than the cap is over_cap, and a SQLite file that is not NSS is a gap", "[certificates_keystore][cert9][bounds]") {
    const auto capped = ks::read_cert9(cert9(), 2);
    REQUIRE(capped.has_value());
    CHECK(capped->certs.size() == 2);
    CHECK(capped->end == ks::NssEnd::over_cap);
    CHECK(ks::read_cert9(cert9(), 3)->end == ks::NssEnd::complete); // the control: room for exactly three

    sqlite3* db = nullptr;
    REQUIRE(sqlite3_open(":memory:", &db) == SQLITE_OK);
    REQUIRE(sqlite3_exec(db, "CREATE TABLE t (a); INSERT INTO t VALUES (1)", nullptr, nullptr, nullptr) == SQLITE_OK);
    sqlite3_int64 size = 0;
    unsigned char* image = sqlite3_serialize(db, "main", &size, 0);
    REQUIRE(image != nullptr);
    std::string other(reinterpret_cast<char*>(image), static_cast<std::size_t>(size));
    sqlite3_free(image);
    sqlite3_close(db);
    const auto got = scan::parse_scan_file("cert9.db", other);
    CHECK(got.objects.empty());
    CHECK(has_gap(got, "unreadable_file")); // an unreadable schema is a gap, never "no certificates"

    std::string not_sqlite = "SQLite format 3 but not really";
    const auto no = scan::parse_scan_file("cert9.db", not_sqlite);
    CHECK(no.objects.empty());
    REQUIRE(no.gaps.size() == 1);
    CHECK(no.gaps[0].reason.view() == "format_unsupported");
}

TEST_CASE("cert9: a view over a computed table is refused and no value it would compute is copied", "[certificates_keystore][cert9][bounds]") {
    // the control: the same rows as a plain table read clean
    const std::string honest = image_of(certificate_rows(64).c_str());
    const auto ok = ks::read_cert9(honest, sc::kMaxCertsPerSource);
    REQUIRE(ok.has_value());
    CHECK(ok->certs.size() == 64);
    CHECK(ok->end == ks::NssEnd::complete);
    // the negative: a small image whose nssPublic is a view over a recursive query returning 1 MiB per row
    const std::string view = image_of(
        "CREATE VIEW nssPublic AS WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 64) "
        "SELECT i AS id, x'00000001' AS a0, x'6e' AS a3, zeroblob(1048576) AS a11, x'aa' AS a81, x'bb' AS a82, "
        "NULL AS a62c, NULL AS a62d, NULL AS a62e, NULL AS a62f FROM n;");
    CHECK(view.size() < 64 * 1024);
    const auto got = ks::read_cert9(view, sc::kMaxCertsPerSource);
    REQUIRE(got.has_value());
    CHECK(got->certs.empty());
    CHECK(got->end == ks::NssEnd::unreadable);
    std::string bytes = view;
    const auto parsed = scan::parse_scan_file("cert9.db", bytes);
    CHECK(parsed.objects.empty());
    CHECK(has_gap(parsed, "unreadable_file")); // a gap, never "no certificates"
}

TEST_CASE("cert9: values larger than the image itself end the read over_cap with nothing retained",
          "[certificates_keystore][cert9][bounds]") {
    // a plain table whose certificate column is COMPUTED (a generated column): the image stays small, every row would
    // be 1 MiB. The retained-byte budget (the image's own size) ends the read at the first value past it.
    const auto hostile = [](const char* size) {
        return image_of((std::string("CREATE TABLE nssPublic (id INTEGER PRIMARY KEY, a0 BLOB, a3 BLOB, "
                                     "a11 BLOB GENERATED ALWAYS AS (zeroblob(") +
                         size + ")), a81 BLOB, a82 BLOB, a62c BLOB, a62d BLOB, a62e BLOB, a62f BLOB); " +
                         "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 8) "
                         "INSERT INTO nssPublic (id, a0, a3, a81, a82) SELECT i, x'00000001', x'6e', x'aa', x'bb' FROM n;")
                            .c_str());
    };
    const std::string big = hostile("1048576");
    CHECK(big.size() < 64 * 1024);
    const auto got = ks::read_cert9(big, sc::kMaxCertsPerSource);
    REQUIRE(got.has_value());
    CHECK(got->end == ks::NssEnd::over_cap);
    CHECK(got->certs.empty()); // not one 1 MiB value was copied
    std::string bytes = big;
    CHECK(has_gap(scan::parse_scan_file("cert9.db", bytes), "resource_exhausted"));
    // the control: the same table with small computed values reads in full
    const std::string small = hostile("16");
    const auto fine = ks::read_cert9(small, sc::kMaxCertsPerSource);
    REQUIRE(fine.has_value());
    CHECK(fine->end == ks::NssEnd::complete);
    CHECK(fine->certs.size() == 8);
}

TEST_CASE("cert9: a computed trust value over the value limit is refused before any copy",
          "[certificates_keystore][cert9][bounds]") {
    const auto read = [](int size) {
        return ks::read_cert9(image_of((std::string("CREATE TABLE nssPublic (id INTEGER PRIMARY KEY, a0 BLOB, a3 BLOB, a11 BLOB, "
                                                    "a81 BLOB, a82 BLOB, a62c BLOB GENERATED ALWAYS AS (zeroblob(") +
                                        std::to_string(size) +
                                        ")), a62d BLOB, a62e BLOB, a62f BLOB); INSERT INTO nssPublic (id, a0, a81, a82) "
                                        "VALUES (1, x'0000000b', x'aa', x'bb');")
                                           .c_str()),
                              sc::kMaxCertsPerSource);
    };
    const auto over = read(ks::kNssValueLimit + 1);
    REQUIRE(over.has_value());
    CHECK(over->end == ks::NssEnd::unreadable);
    CHECK(read(16)->end == ks::NssEnd::complete); // the control
}

TEST_CASE("cert9: the data query plans no temporary sorter on any schema, so the retained-byte budget holds",
          "[certificates_keystore][cert9][bounds]") {
    // `ORDER BY id` plans a TEMP B-TREE whenever the image has no index on id: the sorter materialises every row
    // before the reader can charge one. The query has no ORDER BY, so no schema can make it plan a sorter.
    const std::string cols = "a0 BLOB, a3 BLOB, a11 BLOB, a81 BLOB, a82 BLOB, a62c BLOB, a62d BLOB, a62e BLOB, a62f BLOB)";
    const std::map<std::string, std::string> schemas = {
        {"no index on id", "CREATE TABLE nssPublic (id, " + cols + ";"},
        {"a column named rowid", "CREATE TABLE nssPublic (rowid, id, " + cols + ";"},
        {"an index on a0", "CREATE TABLE nssPublic (id, " + cols + "; CREATE INDEX nssA0 ON nssPublic (a0);"},
    };
    const std::string query(ks::kNssDataQuery);
    for (const auto& [name, schema] : schemas) {
        DYNAMIC_SECTION(name) {
            CHECK(plan_of(schema, query).find("TEMP B-TREE") == std::string::npos);
            // the control: the same text with the old ORDER BY id does plan one, so the check above can fail
            CHECK(plan_of(schema, query + " ORDER BY id").find("TEMP B-TREE") != std::string::npos);
        }
    }
}

TEST_CASE("cert9: the same certificate in two rows is two places, with no file offset", "[certificates_keystore][cert9]") {
    std::string two = image_of((std::string(kNssPublic) +
                                "INSERT INTO nssPublic VALUES (1, x'00000001', x'6f6e65', x'3003020100', x'aa', x'bb', NULL, NULL, NULL, NULL), "
                                "(2, x'00000001', x'74776f', x'3003020100', x'aa', x'bc', NULL, NULL, NULL, NULL);")
                                   .c_str());
    const auto got = scan::parse_scan_file("cert9.db", two);
    REQUIRE(got.objects.size() == 2);
    CHECK(got.objects[0].der == got.objects[1].der);
    CHECK(got.objects[0].alias == "one");
    CHECK(got.objects[1].alias == "two");
    for (const cd::FileObject& o : got.objects)
        CHECK_FALSE(o.offset.has_value()); // a row of an image has no file offset
    CHECK(cd::occurrence_discriminator(got.objects[0]) != cd::occurrence_discriminator(got.objects[1]));
}

TEST_CASE("cert9: certificates and trust rows past the cap end the read over_cap through the scan parser",
          "[certificates_keystore][cert9][bounds]") {
    const int cap = static_cast<int>(sc::kMaxCertsPerSource);
    std::string exact = image_of(certificate_rows(cap).c_str());
    const auto at_cap = scan::parse_scan_file("cert9.db", exact);
    CHECK(at_cap.objects.size() == sc::kMaxCertsPerSource);
    CHECK(at_cap.gaps.empty()); // the control: exactly the cap is complete
    std::string over = image_of(certificate_rows(cap + 1).c_str());
    const auto past = scan::parse_scan_file("cert9.db", over);
    CHECK(past.objects.size() == sc::kMaxCertsPerSource);
    CHECK(has_gap(past, "resource_exhausted"));
    // a trust row past the cap is no silent drop: it could be the row that distrusts a certificate
    const std::string trust_rows = std::string(kNssPublic) +
                                   "INSERT INTO nssPublic VALUES (1, x'0000000b', NULL, NULL, x'01', x'01', x'00000002', "
                                   "x'00000004', x'00000004', x'00000004'), (2, x'0000000b', NULL, NULL, x'02', x'02', "
                                   "x'00000002', x'00000004', x'00000004', x'00000004'), (3, x'0000000b', NULL, NULL, "
                                   "x'03', x'03', x'00000002', x'00000004', x'00000004', x'00000004');";
    const std::string trust = image_of(trust_rows.c_str());
    const auto capped = ks::read_cert9(trust, 2);
    REQUIRE(capped.has_value());
    CHECK(capped->end == ks::NssEnd::over_cap);
    CHECK(ks::read_cert9(trust, 3)->end == ks::NssEnd::complete); // the control: room for all three
}

TEST_CASE("unsupported formats: recognised by name and reported without a read, on every OS", "[certificates_keystore][unsupported]") {
    for (const char* name : {"cert8.db", "a.bcfks", "a.uber", "a.kdb", "CERT8.DB", "store.sst", "A.SST"})
        CHECK(scan::candidate(name) == cd::Admit::unsupported);
    // the control: a name the readers handle is not
    for (const char* name : {"cert9.db", "a.jks", "a.bks", "a.p12"})
        CHECK(scan::candidate(name) == cd::Admit::read);
    // a Windows serialized store has no reader (no real Windows-written fixture exists): format_unsupported, whatever its bytes
    std::string sst = std::string("\x00\x00\x00\x00\x00\x00\x00\x00", 8) + "SST bytes";
    const auto got = scan::parse_scan_file("store.sst", sst);
    CHECK(got.objects.empty());
    REQUIRE(got.gaps.size() == 1);
    CHECK(got.gaps[0].state == cd::CoverageState::partial);
    CHECK(got.gaps[0].reason.view() == "format_unsupported");
}

TEST_CASE("cert9: a trust value counts only when its column holds exactly four bytes", "[certificates_keystore][cert9][bounds]") {
    const auto trust_of = [](const std::string& server) {
        const auto image = image_of((std::string(kNssPublic) +
                                     "INSERT INTO nssPublic VALUES (1, x'00000001', x'6e', x'3003020100', x'aa', x'bb', NULL, NULL, NULL, NULL), "
                                     "(2, x'0000000b', NULL, NULL, x'aa', x'bb', " + server + ", NULL, NULL, NULL);")
                                        .c_str());
        const auto got = ks::read_cert9(image, sc::kMaxCertsPerSource);
        REQUIRE(got.has_value());
        REQUIRE(got->certs.size() == 1);
        return got->certs[0].trust;
    };
    CHECK(trust_of("x'00000002'") == "C,,"); // the control
    CHECK(trust_of("x'000002'") == ",,");
    CHECK(trust_of("x'0000000002'") == ",,");
}

TEST_CASE("cert9: a trust row joins its own issuer and serial split, not another split of the same bytes",
          "[certificates_keystore][cert9]") {
    // issuer 01 / serial 0002 and issuer 0100 / serial 02 are the same octets around a NUL separator
    const auto trust_of = [](const std::string& issuer, const std::string& serial) {
        const auto image = image_of((std::string(kNssPublic) +
                                     "INSERT INTO nssPublic VALUES (1, x'00000001', x'6e', x'3003020100', x'01', x'0002', NULL, NULL, NULL, NULL), "
                                     "(2, x'0000000b', NULL, NULL, " + issuer + ", " + serial + ", x'00000002', NULL, NULL, NULL);")
                                        .c_str());
        const auto got = ks::read_cert9(image, sc::kMaxCertsPerSource);
        REQUIRE(got.has_value());
        REQUIRE(got->certs.size() == 1);
        return got->certs[0].trust;
    };
    CHECK(trust_of("x'01'", "x'0002'") == "C,,"); // the control
    CHECK(trust_of("x'0100'", "x'02'").empty());
}

TEST_CASE("cert9: a certificate whose trust row the cut left unread says so", "[certificates_keystore][cert9][bounds]") {
    // certificate 1 first, then `rows` trust rows for other certificates, its own row the last
    const auto image = [](int rows) {
        return image_of((std::string(kNssPublic) +
                         "INSERT INTO nssPublic VALUES (1, x'00000001', x'6e', x'3003020100', x'aa', x'bb', NULL, NULL, NULL, NULL); "
                         "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < " +
                         std::to_string(rows) +
                         ") INSERT INTO nssPublic SELECT i + 1, x'0000000b', NULL, NULL, CAST(i AS BLOB), x'01', x'00000002', "
                         "NULL, NULL, NULL FROM n; UPDATE nssPublic SET a81 = x'aa', a82 = x'bb' WHERE id = " +
                         std::to_string(rows + 1) + ";")
                            .c_str());
    };
    const auto at_cap = ks::read_cert9(image(2), 2);
    REQUIRE(at_cap->certs.size() == 1);
    CHECK(at_cap->certs[0].trust == "C,,"); // the control: its row is within the cap
    const auto past = ks::read_cert9(image(3), 2);
    REQUIRE(past->certs.size() == 1);
    CHECK(past->end == ks::NssEnd::over_cap);
    CHECK(past->certs[0].trust == "unread");
    // through the scan parser, at the production cap
    const int cap = static_cast<int>(sc::kMaxCertsPerSource);
    const auto whole = scan::parse_scan_file("cert9.db", image(cap));
    REQUIRE(whole.objects.size() == 1);
    CHECK(prop(whole.objects[0], "nss.trust") == "C,,");
    const auto cut = scan::parse_scan_file("cert9.db", image(cap + 1));
    REQUIRE(cut.objects.size() == 1);
    CHECK(prop(cut.objects[0], "nss.trust") == "unread");
    CHECK(has_gap(cut, "resource_exhausted"));
}
