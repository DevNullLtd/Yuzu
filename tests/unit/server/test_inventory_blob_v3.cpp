/**
 * test_inventory_blob_v3.cpp — pure coverage for inventory_blob_v3.hpp (the blob-v3 grammar)
 * and install_type_rules.hpp (the install-type table), plus the section counter's boot
 * pre-seed. No store, no libpq, no clock: every parser case feeds literal wire bytes.
 */

#include <catch2/catch_test_macros.hpp>

#include "install_type_rules.hpp"
#include "inventory_blob_v3.hpp"
#include "inventory_ingestion.hpp"
#include "software_catalog_rules.hpp"
#include "software_inventory_store.hpp"

#include <yuzu/metrics.hpp>

#include <cstddef>
#include <initializer_list>
#include <string>
#include <string_view>
#include <vector>

using namespace yuzu::server;

namespace {

constexpr char kFs = '\x1f'; // field separator
constexpr char kRs = '\x1e'; // record terminator

// One record: fields 0x1F-joined, 0x1E-terminated.
std::string rec(std::initializer_list<std::string_view> fields) {
    std::string out;
    bool first = true;
    for (const auto f : fields) {
        if (!first)
            out += kFs;
        out += f;
        first = false;
    }
    return out + kRs;
}

std::string header() {
    return std::string(kV3Header);
}

// `S` record. duration/bytes are strings so a test can feed junk. `expect` defaults to a valid
// 64-hex value for a delta section (the field a delta must carry) and to empty otherwise; pass
// any literal to override.
std::string sec(std::string_view facet, std::string_view status, std::string_view base = "",
                std::string_view token = "", std::string_view dur = "0",
                std::string_view bytes = "0", std::string_view expect = "auto") {
    const std::string valid(64, 'e');
    if (expect == "auto")
        expect = status == "delta" ? std::string_view(valid) : std::string_view{};
    return rec({"S", facet, status, base, token, dur, bytes, expect});
}

// `+` record with the 16 row slots (slot 14 is the attribute field: empty or canonical).
std::string plus(std::string_view name, std::string_view source,
                 std::string_view install_location = "", std::string_view slot14 = "",
                 std::string_view version = "1.0", std::string_view date = "2026-01-01") {
    return rec({"+", name, version, "Pub", date, "app", "windows", "", "", "x64", "", "", "",
                install_location, slot14, "pkg-id", source});
}

constexpr std::string_view kApps = "installed_apps.list_inventory";
constexpr std::string_view kUpgradeCode = "upgrade_code={12345678-90AB-CDEF-1234-567890ABCDEF}";

const V3Section* find(const V3Report& r, std::string_view facet) {
    for (const auto& s : r.sections) {
        if (s.facet == facet)
            return &s;
    }
    return nullptr;
}

V3Report parse_ok(const std::string& blob) {
    auto r = parse_v3_blob(blob);
    REQUIRE(r.has_value());
    return std::move(*r);
}

} // namespace

TEST_CASE("v3 header detection: only the exact header bytes make a blob v3",
          "[server][inventory_blob_v3]") {
    CHECK(is_v3_blob(header()));
    CHECK(is_v3_blob(header() + sec(kApps, "full")));
    // A v2 blob whose first product is literally named "v3" is still v2.
    CHECK_FALSE(is_v3_blob(std::string("v3") + kFs + "1.0" + kFs + "Pub" + kFs + "2026" + kRs));
    CHECK_FALSE(is_v3_blob(std::string("v3") + kRs));
    CHECK_FALSE(is_v3_blob(std::string(1, kFs) + "v3"));        // header without its terminator
    CHECK_FALSE(is_v3_blob(std::string(1, kFs) + "v30" + kRs)); // a different version token
    CHECK_FALSE(is_v3_blob(""));
    // A non-v3 blob is refused by the parser, not misread.
    auto r = parse_v3_blob(std::string("v3") + kFs + "1.0" + kRs);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error() == V3ParseErrorKind::kNotV3);
    // The header alone names no section: refused, so no caller can mistake it for a stored report.
    auto none = parse_v3_blob(header());
    REQUIRE_FALSE(none.has_value());
    CHECK(none.error() == V3ParseErrorKind::kBadSectionHeader);
}

TEST_CASE("v3 parses every record kind", "[server][inventory_blob_v3]") {
    const std::string h1(64, 'a');
    std::string blob = header();
    blob += sec(kApps, "full", "", "tok", "1234", "5678");
    blob += plus("Alpha", kApps, "C:\\Program Files\\Alpha\\", kUpgradeCode);
    blob += plus("Beta", kApps);
    blob += sec("pkg_inventory.packages", "delta", "basehash");
    blob += rec({"-", h1});
    blob += plus("Gamma", "pkg_inventory.packages");
    blob += sec("components", "full");
    blob += rec({"comp", "jar", "log4j-core", "2.14.1", "pom", "/opt/app/log4j-core.jar", "1048576",
                 "1700000000", "AcmeApp"});
    blob += sec("runtimes.python", "constrained", "", "windows:runtimes:registry_unreadable");
    blob += sec("middleware.ibm_mq", "disabled");

    const V3Report r = parse_ok(blob);
    REQUIRE(r.sections.size() == 5);

    const auto* apps = find(r, kApps);
    REQUIRE(apps != nullptr);
    CHECK(apps->refusal == V3Refusal::kNone);
    CHECK(apps->status == V3Status::kFull);
    CHECK(apps->token == "tok");
    CHECK(apps->duration_ms == 1234);
    CHECK(apps->bytes_read == 5678);
    REQUIRE(apps->rows.size() == 2);
    // Slot 13 and slot 14 (the canonical attribute field) are stored.
    CHECK(apps->rows[0].name == "Alpha");
    CHECK(apps->rows[0].install_location == "C:\\Program Files\\Alpha\\");
    CHECK(apps->rows[0].attributes == kUpgradeCode);
    CHECK(apps->rows[0].package_id == "pkg-id");
    CHECK(apps->rows[0].source == kApps);
    CHECK(apps->rows[1].install_location.empty());
    CHECK(apps->rows[1].attributes.empty());

    const auto* pk = find(r, "pkg_inventory.packages");
    REQUIRE(pk != nullptr);
    CHECK(pk->status == V3Status::kDelta);
    CHECK(pk->base == "basehash");
    REQUIRE(pk->deletions.size() == 1);
    CHECK(pk->deletions[0] == h1);
    CHECK(pk->rows.size() == 1);

    const auto* comp = find(r, kComponentsFacet);
    REQUIRE(comp != nullptr);
    CHECK(comp->refusal == V3Refusal::kNone);
    REQUIRE(comp->components.size() == 1);
    CHECK(comp->components[0].name == "log4j-core");
    CHECK(comp->components[0].version_source == "pom");
    CHECK(comp->components[0].size == 1048576);
    CHECK(comp->components[0].mtime == 1700000000);
    CHECK(comp->components[0].anchor_app == "AcmeApp");

    const auto* py = find(r, "runtimes.python");
    REQUIRE(py != nullptr);
    CHECK(py->status == V3Status::kConstrained);
    CHECK(py->token == "windows:runtimes:registry_unreadable");
    CHECK(py->rows.empty());

    const auto* mq = find(r, "middleware.ibm_mq");
    REQUIRE(mq != nullptr);
    CHECK(mq->status == V3Status::kDisabled);
    CHECK(mq->refusal == V3Refusal::kNone);
}

TEST_CASE("v3 S record field 7 is the expect hash: parsed, mandatory on delta, ignored on full",
          "[server][inventory_blob_v3]") {
    const std::string want(64, 'c');
    SECTION("a delta section parses expect as field 7") {
        const V3Report r = parse_ok(header() + sec(kApps, "delta", "b", "", "0", "0", want));
        REQUIRE(r.sections.size() == 1);
        CHECK(r.sections[0].refusal == V3Refusal::kNone);
        CHECK(r.sections[0].expect == want);
    }
    SECTION("a delta section without a 64-hex expect is refused bad_record") {
        for (const std::string& bad :
             {std::string{}, std::string(63, 'c'), std::string(65, 'c'), std::string(64, 'C'),
              std::string(64, 'g')}) {
            const V3Report r = parse_ok(header() + sec(kApps, "delta", "b", "", "0", "0", bad) +
                                        rec({"-", std::string(64, 'a')}));
            REQUIRE(r.sections.size() == 1);
            CHECK(r.sections[0].refusal == V3Refusal::kBadRecord);
        }
        // The field absent altogether (a six-field header) is the same refusal.
        const V3Report none =
            parse_ok(header() + rec({"S", kApps, "delta", "b", "", "0", "0"}));
        CHECK(none.sections[0].refusal == V3Refusal::kBadRecord);
    }
    SECTION("a full section accepts any expect value and keeps it") {
        const V3Report r = parse_ok(header() + sec(kApps, "full", "", "", "0", "0", "whatever") +
                                    plus("A", kApps));
        REQUIRE(r.sections.size() == 1);
        CHECK(r.sections[0].refusal == V3Refusal::kNone);
        CHECK(r.sections[0].expect == "whatever");
        CHECK(r.sections[0].rows.size() == 1);
    }
}

TEST_CASE("v3 status vocabulary round-trips and only full/delta carry rows",
          "[server][inventory_blob_v3]") {
    for (const auto name :
         {"full", "delta", "constrained", "timeout", "oversize", "not_collected", "disabled"}) {
        const auto st = v3_status_parse(name);
        REQUIRE(st.has_value());
        CHECK(v3_status_name(*st) == name);
        CHECK(v3_status_carries_rows(*st) ==
              (std::string_view(name) == "full" || std::string_view(name) == "delta"));
    }
    CHECK_FALSE(v3_status_parse("").has_value());
    CHECK_FALSE(v3_status_parse("FULL").has_value());
    CHECK_FALSE(v3_status_parse("partial").has_value());
}

TEST_CASE("v3 grammar refusals isolate to the section", "[server][inventory_blob_v3]") {
    struct Case {
        const char* name;
        std::string body; // the section under test, then a clean section follows
        V3Refusal expect;
    };
    const std::string h(64, 'f');
    const std::vector<Case> cases = {
        {"rows in a status-only section", sec(kApps, "constrained") + plus("A", kApps),
         V3Refusal::kRowsInStatusOnly},
        {"a deletion in a status-only section", sec(kApps, "timeout") + rec({"-", h}),
         V3Refusal::kRowsInStatusOnly},
        {"a - record in a full section", sec(kApps, "full") + rec({"-", h}),
         V3Refusal::kDeleteInFull},
        {"source differs from the facet", sec(kApps, "full") + plus("A", "pkg_inventory.packages"),
         V3Refusal::kSourceMismatch},
        {"empty source", sec(kApps, "full") + plus("A", ""), V3Refusal::kSourceMismatch},
        {"unknown status", sec(kApps, "partial") + plus("A", kApps), V3Refusal::kUnknownStatus},
        {"empty status", sec(kApps, "") + plus("A", kApps), V3Refusal::kUnknownStatus},
        {"unknown facet", sec("made_up.source", "full"), V3Refusal::kUnknownFacet},
        {"unknown record kind", sec(kApps, "full") + rec({"?", "x"}), V3Refusal::kUnknownRecord},
        {"a malformed row hash", sec(kApps, "delta", "b") + rec({"-", "not-a-hash"}),
         V3Refusal::kBadRowHash},
        {"an uppercase row hash", sec(kApps, "delta", "b") + rec({"-", std::string(64, 'F')}),
         V3Refusal::kBadRowHash},
        {"a + record in components",
         sec(kComponentsFacet, "full") + plus("A", kComponentsFacet),
         V3Refusal::kWrongRecordForFacet},
        {"a comp record outside components",
         sec(kApps, "full") + rec({"comp", "jar", "x", "1", "pom", "/p", "1", "1", ""}),
         V3Refusal::kWrongRecordForFacet},
        {"a slot 14 that is not canonical (a former uninstall string)",
         sec(kApps, "full") + plus("A", kApps, "", "uninstall.exe /x"), V3Refusal::kBadAttributes},
        {"a slot 14 with a lower-case upgrade code",
         sec(kApps, "full") +
             plus("A", kApps, "", "upgrade_code={12345678-90ab-cdef-1234-567890abcdef}"),
         V3Refusal::kBadAttributes},
        {"a slot 14 with an unknown key",
         sec(kApps, "full") + plus("A", kApps, "", "unknown=1"), V3Refusal::kBadAttributes},
        {"a slot 14 with a trailing separator",
         sec(kApps, "full") + plus("A", kApps, "", std::string(kUpgradeCode) + ";"),
         V3Refusal::kBadAttributes},
        {"a slot 14 over the field cap",
         sec(kApps, "full") + plus("A", kApps, "", std::string(1100, 'a')),
         V3Refusal::kBadAttributes},
        {"an install_date in a local date-and-time form",
         sec(kApps, "full") + plus("A", kApps, "", "", "1.0", "21/05/2026, 10:04"),
         V3Refusal::kBadInstallDate},
        {"an install_date with month 13",
         sec(kApps, "full") + plus("A", kApps, "", "", "1.0", "2026-13-01"),
         V3Refusal::kBadInstallDate},
        {"an install_date in epoch digits",
         sec(kApps, "full") + plus("A", kApps, "", "", "1.0", "1767225600"),
         V3Refusal::kBadInstallDate},
        {"an install_date with trailing text",
         sec(kApps, "full") + plus("A", kApps, "", "", "1.0", "2026-01-01 10:04"),
         V3Refusal::kBadInstallDate},
        {"a bad slot 14 in a delta section",
         sec(kApps, "delta", "b") + plus("A", kApps, "", "junk"), V3Refusal::kBadAttributes},
        {"an unknown comp version_source",
         sec(kComponentsFacet, "full") +
             rec({"comp", "jar", "x", "1", "guess", "/p", "1", "1", ""}),
         V3Refusal::kBadVersionSource},
        {"a comp record with no name",
         sec(kComponentsFacet, "full") + rec({"comp", "jar", "", "1", "pom"}),
         V3Refusal::kBadRecord},
        {"a NUL inside a row field", sec(kApps, "full") + plus(std::string("A\0B", 3), kApps),
         V3Refusal::kNulByte},
        {"a NUL in a row's install location",
         sec(kApps, "full") + plus("A", kApps, std::string("C:\\x\0y", 6)), V3Refusal::kNulByte},
        {"a NUL in the section header token", sec(kApps, "full", "", std::string("t\0k", 3)),
         V3Refusal::kNulByte},
        {"a NUL in a delta section's expect field",
         sec(kApps, "delta", "b", "", "0", "0", std::string(32, 'e') + std::string("\0", 1) +
                                                    std::string(31, 'e')) +
             rec({"-", h}),
         V3Refusal::kNulByte},
        {"a NUL in a comp record",
         sec(kComponentsFacet, "full") +
             rec({"comp", "jar", "x", "1", "pom", std::string("/p\0q", 4), "1", "1", ""}),
         V3Refusal::kNulByte},
        {"a NUL in a record of a status-only section",
         sec(kApps, "constrained") + plus(std::string("A\0", 2), kApps), V3Refusal::kNulByte},
        {"a duplicate facet",
         sec(kApps, "full") + plus("A", kApps) + sec(kApps, "full") + plus("B", kApps),
         V3Refusal::kDuplicateFacet},
    };
    for (const auto& c : cases) {
        CAPTURE(c.name);
        const std::string clean =
            sec("pkg_inventory.packages", "full") + plus("Good", "pkg_inventory.packages");
        const V3Report r = parse_ok(header() + c.body + clean);
        // The clean section after the bad one always survives.
        const auto* good = find(r, "pkg_inventory.packages");
        REQUIRE(good != nullptr);
        CHECK(good->refusal == V3Refusal::kNone);
        REQUIRE(good->rows.size() == 1);
        CHECK(good->rows[0].name == "Good");
        // The refused section is present (so it can be nacked by facet), cleared, and named.
        const V3Section* bad = nullptr;
        for (const auto& s : r.sections) {
            if (s.refusal != V3Refusal::kNone)
                bad = &s;
        }
        REQUIRE(bad != nullptr);
        CHECK(bad->refusal == c.expect);
        CHECK(bad->rows.empty());
        CHECK(bad->deletions.empty());
        CHECK(bad->components.empty());
        CHECK_FALSE(v3_refusal_name(c.expect).empty());
    }
}

TEST_CASE("v3 duplicate facet: the first occurrence applies, only the later one is refused",
          "[server][inventory_blob_v3]") {
    const V3Report r = parse_ok(header() + sec(kApps, "full") + plus("First", kApps) +
                                sec(kApps, "full") + plus("Second", kApps));
    REQUIRE(r.sections.size() == 2);
    CHECK(r.sections[0].refusal == V3Refusal::kNone);
    REQUIRE(r.sections[0].rows.size() == 1);
    CHECK(r.sections[0].rows[0].name == "First");
    CHECK(r.sections[1].refusal == V3Refusal::kDuplicateFacet);
    CHECK(r.sections[1].rows.empty());
}

TEST_CASE(
    "v3 refusal stops at the section boundary: later records of a refused section are skipped",
    "[server][inventory_blob_v3]") {
    // The first bad record refuses the section; the rows after it must not resurrect it.
    const V3Report r = parse_ok(header() + sec(kApps, "full") + plus("A", kApps) +
                                plus("Bad", "pkg_inventory.packages") + plus("C", kApps));
    REQUIRE(r.sections.size() == 1);
    CHECK(r.sections[0].refusal == V3Refusal::kSourceMismatch);
    CHECK(r.sections[0].rows.empty());
}

TEST_CASE("v3 unattributable defects fail the whole blob", "[server][inventory_blob_v3]") {
    SECTION("a record before any section") {
        auto r = parse_v3_blob(header() + plus("A", kApps));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == V3ParseErrorKind::kRecordBeforeSection);
    }
    SECTION("a section header with no facet") {
        auto r = parse_v3_blob(header() + rec({"S", "", "full"}));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == V3ParseErrorKind::kBadSectionHeader);
    }
    SECTION("a section header whose facet is outside the label charset") {
        for (const char* bad : {"Installed_Apps", "a b", "a:b", "a/b", "x\xc3\xa9"}) {
            CAPTURE(bad);
            auto r = parse_v3_blob(header() + rec({"S", bad, "full"}));
            REQUIRE_FALSE(r.has_value());
            CHECK(r.error() == V3ParseErrorKind::kBadSectionHeader);
        }
        auto r = parse_v3_blob(header() + rec({"S", std::string(kV3MaxFacetLen + 1, 'a'), "full"}));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == V3ParseErrorKind::kBadSectionHeader);
    }
    SECTION("a bare S record") {
        auto r = parse_v3_blob(header() + rec({"S"}));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == V3ParseErrorKind::kBadSectionHeader);
    }
}

TEST_CASE("v3 caps: sections, rows and blob bytes", "[server][inventory_blob_v3]") {
    SECTION("exactly kV3MaxSections sections parse; one more fails the whole blob") {
        std::string blob = header();
        for (std::size_t i = 0; i < kV3MaxSections; ++i)
            blob += sec("unknown_" + std::to_string(i), "full");
        const V3Report r = parse_ok(blob);
        CHECK(r.sections.size() == kV3MaxSections);
        blob += sec("unknown_over", "full");
        auto over = parse_v3_blob(blob);
        REQUIRE_FALSE(over.has_value());
        CHECK(over.error() == V3ParseErrorKind::kTooManySections);
    }
    SECTION("rows: kV3MaxRows in one section parse; the next row refuses its section only") {
        std::string rows;
        for (std::size_t i = 0; i < kV3MaxRows; ++i)
            rows += plus("n" + std::to_string(i), kApps);
        const std::string tail = sec("pkg_inventory.packages", "constrained");
        {
            const V3Report r = parse_ok(header() + sec(kApps, "full") + rows + tail);
            REQUIRE(r.sections.size() == 2);
            CHECK(r.sections[0].refusal == V3Refusal::kNone);
            CHECK(r.sections[0].rows.size() == kV3MaxRows);
        }
        {
            const V3Report r =
                parse_ok(header() + sec(kApps, "full") + rows + plus("one-too-many", kApps) + tail);
            REQUIRE(r.sections.size() == 2);
            CHECK(r.sections[0].refusal == V3Refusal::kRowCap);
            CHECK(r.sections[0].rows.empty());
            // The status-only section after it still parses.
            CHECK(r.sections[1].refusal == V3Refusal::kNone);
            CHECK(r.sections[1].status == V3Status::kConstrained);
        }
    }
    SECTION("rows are counted across sections in one call") {
        std::string a;
        for (std::size_t i = 0; i < kV3MaxRows; ++i)
            a += plus("n" + std::to_string(i), kApps);
        const V3Report r =
            parse_ok(header() + sec(kApps, "full") + a + sec("pkg_inventory.packages", "full") +
                     plus("Late", "pkg_inventory.packages"));
        REQUIRE(r.sections.size() == 2);
        CHECK(r.sections[0].refusal == V3Refusal::kNone);
        CHECK(r.sections[1].refusal == V3Refusal::kRowCap);
    }
    SECTION("a refused section gives its share of the call-wide row budget back") {
        std::string a;
        for (std::size_t i = 0; i < kV3MaxRows; ++i)
            a += plus("n" + std::to_string(i), kApps);
        // The first section fills the whole budget, then breaks the grammar (an unknown record
        // kind), so it is refused and its rows are discarded. The next section must still get
        // the full budget, not a spurious row_cap.
        const V3Report r =
            parse_ok(header() + sec(kApps, "full") + a + rec({"zzz", "x"}) +
                     sec("pkg_inventory.packages", "full") + plus("Late", "pkg_inventory.packages"));
        REQUIRE(r.sections.size() == 2);
        CHECK(r.sections[0].refusal == V3Refusal::kUnknownRecord);
        CHECK(r.sections[0].rows.empty());
        // The storage is released, not just emptied.
        CHECK(r.sections[0].rows.capacity() == 0);
        CHECK(r.sections[0].deletions.capacity() == 0);
        CHECK(r.sections[0].components.capacity() == 0);
        CHECK(r.sections[1].refusal == V3Refusal::kNone);
        CHECK(r.sections[1].rows.size() == 1);
    }
    SECTION("a refused delta section gives its `-` budget and storage back") {
        std::string d;
        for (std::size_t i = 0; i < kV3MaxDeletions; ++i) {
            std::string h = std::to_string(i);
            h.insert(0, 64 - h.size(), 'a');
            d += rec({"-", h});
        }
        const V3Report r =
            parse_ok(header() + sec(kApps, "delta", "b") + d + rec({"zzz", "x"}) +
                     sec("pkg_inventory.packages", "delta", "b") + rec({"-", std::string(64, 'b')}));
        REQUIRE(r.sections.size() == 2);
        CHECK(r.sections[0].refusal == V3Refusal::kUnknownRecord);
        CHECK(r.sections[0].deletions.capacity() == 0);
        CHECK(r.sections[1].refusal == V3Refusal::kNone);
        CHECK(r.sections[1].deletions.size() == 1);
    }
    SECTION("a refused component section gives its `comp` budget and storage back") {
        std::string c;
        for (std::size_t i = 0; i < kV3MaxComponents; ++i)
            c += rec({"comp", "jar", "n" + std::to_string(i), "1", "pom", "/p", "1", "1", ""});
        const V3Report r =
            parse_ok(header() + sec(kComponentsFacet, "full") + c + rec({"zzz", "x"}));
        REQUIRE(r.sections.size() == 1);
        CHECK(r.sections[0].refusal == V3Refusal::kUnknownRecord);
        CHECK(r.sections[0].components.empty());
        CHECK(r.sections[0].components.capacity() == 0);
    }
    SECTION("a blob over kV3MaxBlobBytes is oversize") {
        std::string blob = header() + sec(kApps, "full");
        blob.append(kV3MaxBlobBytes - blob.size() + 1, 'x');
        REQUIRE(blob.size() == kV3MaxBlobBytes + 1);
        auto r = parse_v3_blob(blob);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == V3ParseErrorKind::kOversize);
    }
}

TEST_CASE("v3 field scrub and clamp match the v2 parser's contract",
          "[server][inventory_blob_v3]") {
    // Same vector as the agent/v2 drift guards (test_inventory_sync.cpp kScrubVectorRaw/Expected,
    // test_software_inventory_store.cpp): invalid UTF-8 becomes U+FFFD byte for byte.
    const std::string raw = std::string("X") + "\xc0\x80" + "\xed\xa0\x80" + "\xf4\x90\x80\x80" +
                            "\xc3\xa9" + "\xf0\x9f\x98\x80" + "\xf5";
    const std::string expected = std::string("X") + "\xef\xbf\xbd\xef\xbf\xbd" +
                                 "\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd" +
                                 "\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd" + "\xc3\xa9" +
                                 "\xf0\x9f\x98\x80" + "\xef\xbf\xbd";
    const auto name_of = [](const std::string& name) {
        const V3Report r = parse_ok(header() + sec(kApps, "full") + plus(name, kApps));
        REQUIRE(r.sections.size() == 1);
        REQUIRE(r.sections[0].rows.size() == 1);
        return r.sections[0].rows[0].name;
    };
    CHECK(name_of(raw) == expected);
    CHECK(name_of("Caf\xe9") == std::string("Caf\xef\xbf\xbd")); // cp1252 byte, the v2 UP-IN1 case

    // Clamp on a codepoint boundary, never mid-sequence: 1023 'a' + e-acute (2 bytes) is 1025.
    CHECK(name_of(std::string(1023, 'a') + "\xc3\xa9") == std::string(1023, 'a'));
    // Scrub BEFORE clamp: 400 invalid bytes scrub to 1200 bytes, then clamp to 1023 (341 x 3).
    const std::string clamped = name_of(std::string(400, '\xff'));
    CHECK(clamped.size() == 1023);
    CHECK(clamped.substr(0, 3) == "\xef\xbf\xbd");
    // An under-cap field is untouched.
    CHECK(name_of(std::string(kV3MaxFieldLen, 'b')) == std::string(kV3MaxFieldLen, 'b'));
    // The section header fields are scrubbed the same way.
    const V3Report r = parse_ok(header() + sec(kApps, "constrained", "", "tok\xe9"));
    CHECK(r.sections[0].token == std::string("tok\xef\xbf\xbd"));
}

TEST_CASE("v3 numeric diagnostics read as zero when they are not plain digits",
          "[server][inventory_blob_v3]") {
    // std::string, not const char*: a char pointer cannot carry an embedded NUL, and a NUL is the
    // one byte the digit loop and from_chars could both stop at.
    const std::vector<std::string> junk = {
        "", "-5", "+5", "1.5", "12x", "abc", " 7", "99999999999999999999",
    };
    for (const std::string& j : junk) {
        CAPTURE(j.size(), j);
        const V3Report r = parse_ok(header() + sec(kApps, "constrained", "", "", j, j));
        CHECK(r.sections[0].duration_ms == 0);
        CHECK(r.sections[0].bytes_read == 0);
        CHECK(r.sections[0].refusal == V3Refusal::kNone);
    }
    // A NUL anywhere in the header record refuses the section (the numerics read as zero).
    const std::vector<std::string> nul_junk = {
        std::string("12\0"
                    "3",
                    4),        // a NUL between digits
        std::string("\0", 1),  // a lone NUL
        std::string("5\0", 2), // a trailing NUL
        std::string("\0"
                    "5",
                    2), // a leading NUL
    };
    for (const std::string& j : nul_junk) {
        CAPTURE(j.size(), j);
        const V3Report r = parse_ok(header() + sec(kApps, "constrained", "", "", j, j));
        CHECK(r.sections[0].duration_ms == 0);
        CHECK(r.sections[0].bytes_read == 0);
        CHECK(r.sections[0].refusal == V3Refusal::kNulByte);
    }
}

TEST_CASE("v3 embedded NUL: a facet name fails the blob, a field of a record refuses its section",
          "[server][inventory_blob_v3]") {
    // A NUL inside a facet is outside the facet charset, so it is an unattributable defect (the
    // whole blob is refused) before the known-facet check could name it: it never reaches a
    // need_full string or a metric label.
    const std::string nul_mid = std::string("installed_apps") + '\0' + ".list_inventory";
    for (const std::string& bad : {nul_mid, std::string(1, '\0')}) {
        CAPTURE(bad.size());
        auto r = parse_v3_blob(header() + sec(bad, "full"));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == V3ParseErrorKind::kBadSectionHeader);
    }
    // A NUL inside a `+` field is valid UTF-8 and survives the scrub, but the store cannot keep
    // it (the text bound to Postgres has no NUL) while the hashes were taken over it, so the
    // section is refused (V3Refusal::kNulByte); the agent writer must never emit one.
    const std::string with_nul("A\0"
                               "B",
                               3);
    const V3Report r = parse_ok(header() + sec(kApps, "full") + plus(with_nul, kApps));
    REQUIRE(r.sections.size() == 1);
    CHECK(r.sections[0].refusal == V3Refusal::kNulByte);
    CHECK(r.sections[0].rows.empty());
}

TEST_CASE("v3 drops a 17th token and a nameless row", "[server][inventory_blob_v3]") {
    // A newer agent's extra token is dropped (as the v2 parser does); a nameless record is not a
    // row. A record short of the source slot fails the source check instead.
    std::string longer = plus("A", kApps);
    longer.pop_back();
    longer += kFs;
    longer += "extra";
    longer += kRs;
    std::string shorter = rec({"+", "B", "1"});
    const V3Report r = parse_ok(header() + sec(kApps, "full") + longer + plus("", kApps));
    REQUIRE(r.sections.size() == 1);
    CHECK(r.sections[0].refusal == V3Refusal::kNone);
    REQUIRE(r.sections[0].rows.size() == 1); // the nameless row is not a row
    CHECK(r.sections[0].rows[0].name == "A");
    CHECK(r.sections[0].rows[0].source == kApps);

    const V3Report s2 = parse_ok(header() + sec(kApps, "full") + shorter);
    REQUIRE(s2.sections.size() == 1);
    CHECK(s2.sections[0].refusal == V3Refusal::kSourceMismatch);
}

TEST_CASE("v3 slot 14 is the attribute field: kept when canonical, empty as before, a refusal only for its section",
          "[server][inventory_blob_v3][attributes]") {
    CHECK(v3_refusal_name(V3Refusal::kBadAttributes) == "bad_attributes");
    // A canonical value is kept on the row, whole; an empty slot parses exactly as it always did.
    {
        const V3Report r = parse_ok(header() + sec(kApps, "full") +
                                    plus("With", kApps, "", kUpgradeCode) + plus("Without", kApps));
        REQUIRE(r.sections.size() == 1);
        CHECK(r.sections[0].refusal == V3Refusal::kNone);
        REQUIRE(r.sections[0].rows.size() == 2);
        CHECK(r.sections[0].rows[0].attributes == kUpgradeCode);
        CHECK(r.sections[0].rows[0].package_id == "pkg-id"); // slot 15 still lands in package_id
        CHECK(r.sections[0].rows[0].source == kApps);
        CHECK(r.sections[0].rows[1].attributes.empty());
        CHECK(r.sections[0].rows[1].package_id == "pkg-id");
    }
    // A non-canonical value refuses THAT section only, with every row of it cleared: the section
    // before and the one after still apply.
    {
        const V3Report r = parse_ok(
            header() + sec("pkg_inventory.packages", "full") +
            plus("Before", "pkg_inventory.packages") + sec(kApps, "full") + plus("Ok", kApps) +
            plus("Bad", kApps, "", "upgrade_code=nope") + plus("AfterBad", kApps) +
            sec("runtimes.python", "full") + plus("After", "runtimes.python", "", kUpgradeCode));
        REQUIRE(r.sections.size() == 3);
        const auto* before = find(r, "pkg_inventory.packages");
        REQUIRE(before != nullptr);
        CHECK(before->refusal == V3Refusal::kNone);
        CHECK(before->rows.size() == 1);
        const auto* bad = find(r, kApps);
        REQUIRE(bad != nullptr);
        CHECK(bad->refusal == V3Refusal::kBadAttributes);
        CHECK(bad->rows.empty());
        const auto* after = find(r, "runtimes.python");
        REQUIRE(after != nullptr);
        CHECK(after->refusal == V3Refusal::kNone);
        REQUIRE(after->rows.size() == 1);
        CHECK(after->rows[0].attributes == kUpgradeCode);
    }
}

TEST_CASE("v3 install_date: an ISO date and an empty one parse, and the refusal is named",
          "[server][inventory_blob_v3]") {
    CHECK(v3_refusal_name(V3Refusal::kBadInstallDate) == "bad_install_date");
    const V3Report r = parse_ok(header() + sec(kApps, "full") + plus("Dated", kApps) +
                                plus("Undated", kApps, "", "", "1.0", ""));
    REQUIRE(r.sections.size() == 1);
    CHECK(r.sections[0].refusal == V3Refusal::kNone);
    REQUIRE(r.sections[0].rows.size() == 2);
    CHECK(r.sections[0].rows[0].install_date == "2026-01-01");
    CHECK(r.sections[0].rows[1].install_date.empty());
}

TEST_CASE("v3 a 0x1E or 0x1F byte inside a field frames the record and never reaches a parsed "
          "field",
          "[server][inventory_blob_v3]") {
    // The stored canonical records (row and component hashes, identity_key segments) rely on no
    // stored field holding a separator. The parser splits on both bytes, so a producer that
    // leaves one inside a name or path shifts or cuts its record; it can never store one.
    const auto clean = [](std::string_view f) { return f.find_first_of("\x1e\x1f") == f.npos; };
    const auto comp_rec = [](std::string_view name, std::string_view path) {
        return rec({"comp", "jar", name, "1.0", "pom", path, "10", "20", "App"});
    };
    const auto comp_sec = [&](const std::string& record) {
        const V3Report r = parse_ok(header() + sec("components", "full") + record);
        REQUIRE(r.sections.size() == 1);
        return r.sections[0];
    };

    // 0x1F in a path: the fields shift (size reads the tail of the path as 0); nothing kept
    // carries the byte.
    const auto shifted = comp_sec(comp_rec("core", std::string("/opt/a") + kFs + "b.jar"));
    CHECK(shifted.refusal == V3Refusal::kNone);
    REQUIRE(shifted.components.size() == 1);
    const auto& c = shifted.components[0];
    CHECK(c.path == "/opt/a");
    CHECK(c.size == 0);
    CHECK(c.mtime == 10);
    CHECK(c.anchor_app == "20");
    for (const auto f : {std::string_view(c.kind), std::string_view(c.name),
                         std::string_view(c.version), std::string_view(c.version_source),
                         std::string_view(c.path), std::string_view(c.anchor_app)})
        CHECK(clean(f));

    // 0x1F in a name: the shift lands a version in version_source, refused.
    const auto by_name = comp_sec(comp_rec(std::string("log4j") + kFs + "core", "/opt/a.jar"));
    CHECK(by_name.refusal == V3Refusal::kBadVersionSource);
    CHECK(by_name.components.empty());

    // 0x1E in a path: the record ends there and its tail is an unknown record, refused.
    const auto cut = comp_sec(comp_rec("core", std::string("/opt/a") + kRs + "b.jar"));
    CHECK(cut.refusal == V3Refusal::kUnknownRecord);
    CHECK(cut.components.empty());

    // 0x1F in a `+` row name shifts the source slot: refused as a source mismatch.
    const V3Report row = parse_ok(header() + sec(kApps, "full") +
                                  plus(std::string("Al") + kFs + "pha", kApps));
    REQUIRE(row.sections.size() == 1);
    CHECK(row.sections[0].refusal == V3Refusal::kSourceMismatch);
    CHECK(row.sections[0].rows.empty());
}

TEST_CASE("v3 empty records are skipped", "[server][inventory_blob_v3]") {
    std::string blob = header() + sec(kApps, "full");
    blob += kRs; // an empty record
    const V3Report r = parse_ok(blob + plus("A", kApps));
    REQUIRE(r.sections.size() == 1);
    CHECK(r.sections[0].rows.size() == 1);
}

TEST_CASE("v3 NUL: the refused section is cleared and later sections still apply",
          "[server][inventory_blob_v3]") {
    // Two names that differ only by a NUL would hash apart and store alike once the NUL is
    // dropped on the way to Postgres, so the whole section is refused instead.
    const V3Report r = parse_ok(header() + sec(kApps, "full") + plus("AB", kApps) +
                                plus(std::string("A\0B", 3), kApps) + sec("pkg_inventory.packages", "full") +
                                plus("Good", "pkg_inventory.packages"));
    REQUIRE(r.sections.size() == 2);
    CHECK(r.sections[0].refusal == V3Refusal::kNulByte);
    CHECK(r.sections[0].rows.empty()); // the clean row of the same section goes with it
    CHECK(v3_refusal_name(V3Refusal::kNulByte) == "nul_byte");
    CHECK(r.sections[1].refusal == V3Refusal::kNone);
    REQUIRE(r.sections[1].rows.size() == 1);
}

TEST_CASE("v3 an unterminated final record is refused, never applied",
          "[server][inventory_blob_v3]") {
    const auto unterminated = [](std::string record) {
        record.pop_back();
        return record;
    };
    SECTION("a truncated row refuses its own section; earlier sections are untouched") {
        const V3Report r =
            parse_ok(header() + sec("pkg_inventory.packages", "full") +
                     plus("Good", "pkg_inventory.packages") + sec(kApps, "full") + plus("A", kApps) +
                     unterminated(plus("B", kApps)));
        REQUIRE(r.sections.size() == 2);
        CHECK(r.sections[0].refusal == V3Refusal::kNone);
        REQUIRE(r.sections[0].rows.size() == 1);
        CHECK(r.sections[1].refusal == V3Refusal::kUnterminated);
        CHECK(r.sections[1].rows.empty()); // the complete row A is not applied alone
        CHECK(v3_refusal_name(V3Refusal::kUnterminated) == "unterminated");
    }
    SECTION("the first refusal of a section is kept") {
        const V3Report r = parse_ok(header() + sec(kApps, "full") + plus("A", "other.source") +
                                    unterminated(plus("B", kApps)));
        REQUIRE(r.sections.size() == 1);
        CHECK(r.sections[0].refusal == V3Refusal::kSourceMismatch);
    }
    SECTION("a truncated section header fails the whole blob") {
        auto r = parse_v3_blob(header() + sec(kApps, "full") + plus("A", kApps) +
                               unterminated(sec("pkg_inventory.packages", "full")));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == V3ParseErrorKind::kBadSectionHeader);
    }
    SECTION("a truncated record before any section fails the whole blob") {
        auto r = parse_v3_blob(header() + unterminated(plus("A", kApps)));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == V3ParseErrorKind::kRecordBeforeSection);
    }
    SECTION("a delta header cut off inside its expect field fails the whole blob") {
        auto r = parse_v3_blob(header() + sec(kApps, "full") + plus("A", kApps) +
                               unterminated(sec("pkg_inventory.packages", "delta", "b")));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == V3ParseErrorKind::kBadSectionHeader);
    }
    SECTION("a header alone is not a section") {
        CHECK_FALSE(parse_v3_blob(header() + unterminated(sec(kApps, "full"))).has_value());
    }
}

TEST_CASE("install_type_for: the source table is total over kSoftwareSources",
          "[server][install_type]") {
    for (const auto& src : software_catalog::kSoftwareSources) {
        CAPTURE(src.value);
        const auto t = install_type_for(src.value, "");
        CHECK_FALSE(t.empty());
        CHECK(is_install_type(t));
        // The source wins over a contradicting ecosystem, except the one ecosystem-refined
        // source (next test case).
        if (src.value != kEcosystemRefinedSource)
            CHECK(install_type_for(src.value, "rpm") == t);
    }
    CHECK(install_type_for("installed_apps.list_inventory", "") == "installer");
    CHECK(install_type_for("pkg_inventory.managers", "") == "package_manager");
    CHECK(install_type_for("pkg_inventory.packages", "") == "package_manager");
    CHECK(install_type_for("pkg_inventory.store_packages", "") == "store");
    CHECK(install_type_for("windows_optional_features.list", "") == "optional_feature");
    CHECK(install_type_for("msi_packages.list_inventory", "") == "msi");
    CHECK(install_type_for("runtimes.python", "") == "runtime");
    CHECK(install_type_for("runtimes.dotnet", "") == "runtime");
    CHECK(install_type_for("runtimes.jvm", "") == "runtime");
    CHECK(install_type_for("middleware.ibm_mq", "") == "middleware");
    CHECK(install_type_for("hardware.drivers_inventory", "") == "driver");
}

TEST_CASE("install_type_for: installed_apps rows read their Linux package ecosystem",
          "[server][install_type]") {
    // The same package is package_manager whether the agent stamped a source or not.
    for (const char* eco : {"deb", "rpm", "apk", "pacman"}) {
        CAPTURE(eco);
        CHECK(install_type_for("installed_apps.list_inventory", eco) == "package_manager");
        CHECK(install_type_for("installed_apps.list_inventory", eco) ==
              install_type_for("", eco));
    }
    for (const char* eco : {"windows", "macos", "macos_pkgutil", "", "made_up"}) {
        CAPTURE(eco);
        CHECK(install_type_for("installed_apps.list_inventory", eco) == "installer");
    }
    // Source-first for every other source: a contradicting ecosystem changes nothing.
    CHECK(install_type_for("pkg_inventory.store_packages", "rpm") == "store");
    CHECK(install_type_for("msi_packages.list_inventory", "deb") == "msi");
    CHECK(install_type_for("runtimes.python", "rpm") == "runtime");
}

TEST_CASE("install_type_for: an empty or unknown source falls back by ecosystem",
          "[server][install_type]") {
    struct Row {
        const char* ecosystem;
        const char* expect;
    };
    for (const auto& r :
         {Row{"msi", "msi"}, Row{"optional_feature", "optional_feature"}, Row{"python", "runtime"},
          Row{"ibm_mq", "middleware"}, Row{"snap", "store"}, Row{"flatpak", "store"},
          Row{"brew", "package_manager"}, Row{"rpm", "package_manager"},
          Row{"deb", "package_manager"}, Row{"apk", "package_manager"},
          Row{"pacman", "package_manager"}, Row{"windows", "installer"}, Row{"macos", "installer"},
          Row{"macos_pkgutil", "installer"}, Row{"", ""}, Row{"made_up", ""}}) {
        CAPTURE(r.ecosystem);
        CHECK(install_type_for("", r.ecosystem) == r.expect);
        CHECK(install_type_for("some.future_source", r.ecosystem) == r.expect);
    }
}

TEST_CASE("the section outcome labels are the literals the alerts and the manual name",
          "[server][inventory_v3][metrics]") {
    // YuzuInventorySectionIngestRefused reads "rejected", YuzuInventorySectionDeltaMismatch
    // reads "mismatch", and metrics.md lists all six: a rename must be deliberate.
    CHECK(v3_section_outcome_name(V3SectionOutcome::kStored) == "stored");
    CHECK(v3_section_outcome_name(V3SectionOutcome::kStatusOnly) == "status_only");
    CHECK(v3_section_outcome_name(V3SectionOutcome::kNeedFull) == "need_full");
    CHECK(v3_section_outcome_name(V3SectionOutcome::kMismatch) == "mismatch");
    CHECK(v3_section_outcome_name(V3SectionOutcome::kRejected) == "rejected");
    CHECK(v3_section_outcome_name(V3SectionOutcome::kError) == "error");
    CHECK(kV3SectionOutcomes.size() == 6);
}

TEST_CASE("seed_section_ingest_series creates every closed facet x outcome series at 0",
          "[server][inventory_v3][metrics]") {
    yuzu::MetricsRegistry m;
    seed_section_ingest_series(m);
    const auto text = m.serialize();
    CHECK(text.find("# HELP yuzu_inventory_section_ingest_total ") != std::string::npos);
    CHECK(text.find("# TYPE yuzu_inventory_section_ingest_total counter") != std::string::npos);

    std::vector<std::string> facets{std::string(kComponentsFacet), "unknown"};
    for (const auto& src : software_catalog::kSoftwareSources)
        facets.emplace_back(src.value);
    std::size_t series = 0;
    for (const auto& facet : facets) {
        for (const auto outcome : kV3SectionOutcomes) {
            CAPTURE(facet, v3_section_outcome_name(outcome));
            CHECK(text.find("yuzu_inventory_section_ingest_total{facet=\"" + facet +
                            "\",outcome=\"" + std::string(v3_section_outcome_name(outcome)) +
                            "\"} 0") != std::string::npos);
            ++series;
        }
    }
    // No series beyond the closed set: every sample line of the family is one counted above.
    std::size_t lines = 0;
    for (std::size_t at = text.find("\nyuzu_inventory_section_ingest_total{");
         at != std::string::npos;
         at = text.find("\nyuzu_inventory_section_ingest_total{", at + 1))
        ++lines;
    CHECK(lines == series);

    // The ledger counter's closed `kind` set is seeded too, so its first increment is a rate.
    CHECK(kSoftwareChangeKinds.size() == 3);
    for (const auto kind : kSoftwareChangeKinds) {
        CAPTURE(software_change_kind_name(kind));
        CHECK(text.find("yuzu_software_changes_total{kind=\"" +
                        std::string(software_change_kind_name(kind)) + "\"} 0") !=
              std::string::npos);
    }

    // Idempotent.
    seed_section_ingest_series(m);
    CHECK(m.serialize() == text);
}
