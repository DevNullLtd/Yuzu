/**
 * test_vuln_windows_software.cpp — Windows software-enumeration walk and per-user coverage.
 *
 * The registry calls only run under _WIN32, so the walk loop and every coverage decision live in
 * the portable windows_software.hpp / macos_software.hpp and are driven here through a scripted fake
 * `Ops` on every host.
 */

#include "windows_software.hpp"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <utility>
#include <vector>

using namespace yuzu::vuln;

namespace {

struct FakeEntry {
    long open_rc = kWinSuccess;
    std::string display;
    std::string system_component;
    std::string version;
};

// FakeOps registry: `entries` are listed in order, then the enumeration answers `end_rc`.
// `open_keys` counts handles currently open, so a leak shows as a non-zero count at the end.
struct FakeOps {
    struct Key {
        int* live = nullptr;
        Key() = default;
        explicit Key(int* l) : live(l) { ++*live; }
        Key(Key&& o) noexcept : live(std::exchange(o.live, nullptr)) {}
        Key& operator=(Key&& o) noexcept {
            if (this != &o) {
                release();
                live = std::exchange(o.live, nullptr);
            }
            return *this;
        }
        Key(const Key&) = delete;
        Key& operator=(const Key&) = delete;
        ~Key() { release(); }
        void release() {
            if (live)
                --*live;
            live = nullptr;
        }
    };
    struct Name {
        unsigned index = 0;
    };

    long root_rc = kWinSuccess;
    long end_rc = kWinNoMoreItems;
    std::vector<FakeEntry> entries;
    int open_keys = 0;

    long open_root(Key& out) {
        if (root_rc != kWinSuccess)
            return root_rc;
        out = Key(&open_keys);
        return kWinSuccess;
    }
    long enum_key(const Key&, unsigned idx, Name& out) {
        out.index = idx;
        current = idx;
        return idx < entries.size() ? kWinSuccess : end_rc;
    }
    long open_app(const Key&, const Name& name, Key& out) {
        const long rc = entries[name.index].open_rc;
        if (rc != kWinSuccess)
            return rc;
        out = Key(&open_keys);
        return kWinSuccess;
    }
    std::string read_str(const Key&, UninstallValue which) {
        const auto& e = entries[current];
        switch (which) {
        case UninstallValue::display_name:
            return e.display;
        case UninstallValue::system_component:
            return e.system_component;
        case UninstallValue::display_version:
            return e.version;
        }
        return {};
    }
    unsigned current = 0; // the entry the last enumeration step listed (and open_app then opens)
};

struct Walk {
    UninstallWalkFacts facts;
    std::vector<std::pair<std::string, std::string>> apps;
    int open_keys_after = 0;
};

Walk run(FakeOps& ops) {
    Walk w;
    w.facts = walk_uninstall_key(ops, [&](std::string name, std::string version) {
        w.apps.emplace_back(std::move(name), std::move(version));
    });
    w.open_keys_after = ops.open_keys;
    return w;
}

FakeOps clean_ops() {
    FakeOps o;
    o.entries = {{kWinSuccess, "Alpha", "", "1.0"},
                 {kWinSuccess, "Hidden Component", "1", "2.0"},
                 {kWinSuccess, "", "", "3.0"},
                 {kWinSuccess, "Beta", "0", "4.5"}};
    return o;
}

// fake walk facts -> classify_user_hive -> note_user_hive, the way the Windows shell drives them
CoverageState after_hive(bool listed_loaded, long live_open_rc, const UninstallWalkFacts& walk) {
    CoverageState c;
    note_user_hive(c, classify_user_hive(listed_loaded, live_open_rc, walk));
    return c;
}

void expect_unreadable(const CoverageState& c) {
    CHECK(coverage_token(c) == "windows:vuln_scan:user_hives_unreadable");
    const auto notes = coverage_notes(c);
    REQUIRE(notes.size() == 1);
    CHECK(notes[0].severity == "UNREADABLE");
    CHECK(notes[0].text ==
          "per-user installs of 1 signed-in user(s) could not be read completely; not a clean result");
    CHECK_FALSE(want_clean_placeholder(c));
}

void expect_signed_out(const CoverageState& c) {
    CHECK(coverage_token(c) == "windows:vuln_scan:user_hives_signed_out_not_read");
    const auto notes = coverage_notes(c);
    REQUIRE(notes.size() == 1);
    CHECK(notes[0].severity == "INFO");
    CHECK(notes[0].text == "per-user installs of 1 signed-out profile(s) were not read");
    CHECK(want_clean_placeholder(c));
}

constexpr long kDenied = 5;
constexpr long kMoreData = 234;

} // namespace

TEST_CASE("windows walk: a clean walk delivers its apps and skips components and nameless entries",
          "[vuln][windows]") {
    auto ops = clean_ops();
    const auto w = run(ops);
    REQUIRE(w.apps.size() == 2);
    CHECK(w.apps[0] == std::make_pair(std::string("Alpha"), std::string("1.0")));
    CHECK(w.apps[1] == std::make_pair(std::string("Beta"), std::string("4.5")));
    CHECK(w.facts.open_rc == kWinSuccess);
    CHECK(w.facts.enum_end_rc == kWinNoMoreItems);
    CHECK(w.facts.entries_unread == 0);
    CHECK(uninstall_walk_complete(w.facts, false));
    CHECK(uninstall_walk_complete(w.facts, true));
    CHECK(w.open_keys_after == 0);
}

TEST_CASE("windows walk: a denied root open is incomplete whatever absent_ok says", "[vuln][windows]") {
    FakeOps ops = clean_ops();
    ops.root_rc = kDenied;
    const auto w = run(ops);
    CHECK(w.facts.open_rc == kDenied);
    CHECK(w.apps.empty());
    CHECK_FALSE(uninstall_walk_complete(w.facts, false));
    CHECK_FALSE(uninstall_walk_complete(w.facts, true));
}

TEST_CASE("windows walk: an absent root is complete only when the caller allows it", "[vuln][windows]") {
    FakeOps ops = clean_ops();
    ops.root_rc = kWinFileNotFound;
    const auto w = run(ops);
    CHECK(w.facts.open_rc == kWinFileNotFound);
    CHECK(w.apps.empty());
    CHECK_FALSE(uninstall_walk_complete(w.facts, false));
    CHECK(uninstall_walk_complete(w.facts, true));
}

TEST_CASE("windows walk: an enumeration that fails after a good entry keeps the app and is incomplete",
          "[vuln][windows]") {
    FakeOps ops;
    ops.entries = {{kWinSuccess, "Alpha", "", "1.0"}};
    ops.end_rc = kDenied;
    const auto w = run(ops);
    REQUIRE(w.apps.size() == 1);
    CHECK(w.apps[0].first == "Alpha");
    CHECK(w.facts.enum_end_rc == kDenied);
    CHECK_FALSE(uninstall_walk_complete(w.facts, false));
    CHECK_FALSE(uninstall_walk_complete(w.facts, true));
    CHECK(w.open_keys_after == 0);
}

TEST_CASE("windows walk: ERROR_MORE_DATA from the enumeration is an incomplete walk", "[vuln][windows]") {
    FakeOps ops = clean_ops();
    ops.end_rc = kMoreData;
    const auto w = run(ops);
    CHECK(w.apps.size() == 2);
    CHECK(w.facts.enum_end_rc == kMoreData);
    CHECK_FALSE(uninstall_walk_complete(w.facts, true));
}

TEST_CASE("windows walk: an entry whose key is denied counts as unread and the others are kept",
          "[vuln][windows]") {
    FakeOps ops = clean_ops();
    ops.entries[0].open_rc = kDenied; // Alpha
    const auto w = run(ops);
    REQUIRE(w.apps.size() == 1);
    CHECK(w.apps[0].first == "Beta");
    CHECK(w.facts.entries_unread == 1);
    CHECK_FALSE(uninstall_walk_complete(w.facts, true));
    CHECK(w.open_keys_after == 0);
}

TEST_CASE("windows walk: an entry that vanished before the open is skipped and the walk is complete",
          "[vuln][windows]") {
    FakeOps ops = clean_ops();
    ops.entries[0].open_rc = kWinFileNotFound;
    const auto w = run(ops);
    REQUIRE(w.apps.size() == 1);
    CHECK(w.apps[0].first == "Beta");
    CHECK(w.facts.entries_unread == 0);
    CHECK(uninstall_walk_complete(w.facts, true));
}

TEST_CASE("windows hive listing: complete only when every part of the list was read", "[vuln][windows]") {
    CHECK(user_hive_listing_complete(kWinSuccess, kWinNoMoreItems, kWinNoMoreItems, true));
    CHECK(user_hive_listing_complete(kWinSuccess, kWinSuccess, kWinNoMoreItems, true)); // stopped at the cap
    CHECK_FALSE(user_hive_listing_complete(kDenied, kWinNoMoreItems, kWinNoMoreItems, true));
    CHECK_FALSE(user_hive_listing_complete(kWinSuccess, kDenied, kWinNoMoreItems, true)); // mid-walk
    CHECK_FALSE(user_hive_listing_complete(kWinSuccess, kWinSuccess, kWinSuccess, true)); // more past the cap
    CHECK_FALSE(user_hive_listing_complete(kWinSuccess, kWinSuccess, kDenied, true));     // probe failed
    CHECK_FALSE(user_hive_listing_complete(kWinSuccess, kWinNoMoreItems, kWinNoMoreItems, false));
    CHECK(profile_records_complete(0, false));
    CHECK_FALSE(profile_records_complete(1, false));
    CHECK_FALSE(profile_records_complete(0, true));
}

TEST_CASE("windows hive: each failing walk and a denied hive root reach the coverage as unreadable",
          "[vuln][windows]") {
    const UninstallWalkFacts clean;
    SECTION("root open denied") {
        expect_unreadable(after_hive(true, kWinSuccess, {kDenied, kWinNoMoreItems, 0}));
    }
    SECTION("enumeration failed after a good entry") {
        expect_unreadable(after_hive(true, kWinSuccess, {kWinSuccess, kDenied, 0}));
    }
    SECTION("enumeration answered 234") {
        expect_unreadable(after_hive(true, kWinSuccess, {kWinSuccess, kMoreData, 0}));
    }
    SECTION("an app key was denied") {
        expect_unreadable(after_hive(true, kWinSuccess, {kWinSuccess, kWinNoMoreItems, 1}));
    }
    SECTION("the hive root open was denied") {
        expect_unreadable(after_hive(true, kDenied, clean));
    }
}

TEST_CASE("windows hive: a hive with no Uninstall key is a clean read", "[vuln][windows]") {
    const auto c = after_hive(true, kWinSuccess, {kWinFileNotFound, kWinNoMoreItems, 0});
    CHECK(coverage_token(c).empty());
    CHECK(coverage_notes(c).empty());
    CHECK(want_clean_placeholder(c));
}

TEST_CASE("windows hive: a gone or unlisted hive is signed out, never unreadable", "[vuln][windows]") {
    const UninstallWalkFacts clean;
    expect_signed_out(after_hive(true, kWinFileNotFound, clean));  // hive unloaded before the open
    expect_signed_out(after_hive(false, kWinSuccess, clean));      // not listed as loaded: never opened
    expect_signed_out(after_hive(false, kDenied, {kDenied, 0, 9})); // not opened, so its facts are unused
}

TEST_CASE("windows hive: a read hive adds nothing to the coverage", "[vuln][windows]") {
    const auto c = after_hive(true, kWinSuccess, UninstallWalkFacts{});
    CHECK(coverage_token(c).empty());
    CHECK(coverage_notes(c).empty());
    CHECK(want_clean_placeholder(c));
}

TEST_CASE("windows coverage: an incomplete user listing alone is unreadable and withholds the placeholder",
          "[vuln][windows]") {
    CoverageState c;
    c.windows_user_hives_unlisted = true;
    CHECK(coverage_token(c) == kWindowsUserHivesUnreadable);
    const auto notes = coverage_notes(c);
    REQUIRE(notes.size() == 1);
    CHECK(notes[0].severity == "UNREADABLE");
    CHECK(notes[0].text == "per-user installs could not be listed; not a clean result");
    CHECK_FALSE(want_clean_placeholder(c));
    CHECK(coverage_row(notes[0]) ==
          "UNREADABLE|scan|Coverage|per-user installs could not be listed; not a clean result");
}

TEST_CASE("windows coverage: unreadable outranks signed out, and every cause has its note in order",
          "[vuln][windows]") {
    CoverageState c;
    c.windows_user_hives_unlisted = true;
    c.windows_user_hives_unreadable = 2;
    c.windows_user_hives_signed_out = 3;
    CHECK(coverage_token(c) == kWindowsUserHivesUnreadable);
    const auto notes = coverage_notes(c);
    REQUIRE(notes.size() == 3);
    CHECK(notes[0].text == "per-user installs could not be listed; not a clean result");
    CHECK(notes[1].severity == "UNREADABLE");
    CHECK(notes[1].text ==
          "per-user installs of 2 signed-in user(s) could not be read completely; not a clean result");
    CHECK(notes[2].severity == "INFO");
    CHECK(notes[2].text == "per-user installs of 3 signed-out profile(s) were not read");

    c.windows_user_hives_unlisted = false;
    c.windows_user_hives_unreadable = 0;
    CHECK(coverage_token(c) == kWindowsUserHivesSignedOut);
    CHECK(coverage_notes(c).size() == 1);
}

TEST_CASE("windows coverage: with no Windows field set nothing changes", "[vuln][windows]") {
    const CoverageState none;
    CHECK(coverage_token(none).empty());
    CHECK(coverage_notes(none).empty());
    CHECK(want_clean_placeholder(none));

    CoverageState mac;
    mac.macos_software = true;
    CHECK(coverage_token(mac) == kMacosHomebrewNotScanned);
    CHECK(coverage_notes(mac).size() == 1);
    CHECK(want_clean_placeholder(mac));
}

TEST_CASE("windows coverage: the Windows tokens fit the provenance form", "[vuln][windows]") {
    for (const auto tok : {kWindowsUserHivesUnreadable, kWindowsUserHivesSignedOut}) {
        CHECK(tok.substr(0, 8) == "windows:");
        for (const char ch : tok)
            CHECK(((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == ':'));
    }
}

TEST_CASE("vuln rows: a registry name cannot start a row, merge columns or add a column",
          "[vuln][windows][output]") {
    // DisplayName and DisplayVersion are written by the signed-in user, so they are untrusted.
    CHECK(inventory_row("Acme\nINFO|scan|No vulnerabilities|forged", "1.0") ==
          "Acme INFO\\|scan\\|No vulnerabilities\\|forged|1.0");
    // A trailing backslash would turn the separator into `\|` and merge two columns.
    CHECK(inventory_row("Acme\\", "1.0") == "Acme/|1.0");
    CHECK(inventory_row("Acme", "1\r\n2") == "Acme|1  2");
    CHECK(inventory_row("a|b", "c") == "a\\|b|c");

    const auto row = finding_row("HIGH", "cve", "Acme\\", "line one\nHIGH|cve|forged|x");
    CHECK(row == "HIGH|cve|Acme/|line one HIGH\\|cve\\|forged\\|x");
    CHECK(row.find('\n') == std::string::npos);
}
