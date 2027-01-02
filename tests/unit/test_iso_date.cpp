// agents/shared/iso_date.hpp: the install_date text form. Pure, every OS.

#include <catch2/catch_test_macros.hpp>

#include <iso_date.hpp>

#include <limits>
#include <string_view>

using yuzu::shared::is_iso_date;
using yuzu::shared::iso_date_from_epoch_digits;
using yuzu::shared::iso_date_from_epoch_utc;
using yuzu::shared::iso_date_from_yyyymmdd;

TEST_CASE("iso_date: an epoch is the UTC calendar date, empty out of range", "[iso_date]") {
    CHECK(iso_date_from_epoch_utc(0) == "1970-01-01");
    CHECK(iso_date_from_epoch_utc(1709164800) == "2024-02-29");
    CHECK(iso_date_from_epoch_utc(86399) == "1970-01-01");
    CHECK(iso_date_from_epoch_utc(86400) == "1970-01-02");
    CHECK(iso_date_from_epoch_utc(32503679999) == "2999-12-31");
    CHECK(iso_date_from_epoch_utc(32503680000).empty());
    CHECK(iso_date_from_epoch_utc(-1).empty());
    CHECK(iso_date_from_epoch_utc(std::numeric_limits<std::int64_t>::max()).empty());

    CHECK(iso_date_from_epoch_digits("1767225600") == "2026-01-01");
    for (const std::string_view bad : {"", "-", "17x", "1767225600 ", "99999999999999999999"}) {
        CAPTURE(bad);
        CHECK(iso_date_from_epoch_digits(bad).empty());
    }
}

TEST_CASE("iso_date: eight digits forming a real date, else empty", "[iso_date]") {
    CHECK(iso_date_from_yyyymmdd("20240229") == "2024-02-29");
    for (const std::string_view bad : {"20241301", "20240431", "2024010", "202401011", "2024010a",
                                       "20240 01", "-0240101", ""}) {
        CAPTURE(bad);
        CHECK(iso_date_from_yyyymmdd(bad).empty());
    }
}

TEST_CASE("iso_date: is_iso_date is protection_date_ok up to year 2999, whole string",
          "[iso_date]") {
    CHECK(is_iso_date("2026-01-01"));
    CHECK(is_iso_date("2999-12-31"));
    CHECK_FALSE(is_iso_date("3000-01-01"));
    for (const std::string_view v :
         {"2026-01-01", "2024-02-29", "2999-12-31", "2023-02-29", "2026-13-01", "2026-04-31",
          "1969-12-31", "2026-1-01", "2026-01-01 ", " 2026-01-01", "2026/01/01", "20260101",
          "1767225600", "Sun Nov 19 22:25:36 2023", "-", ""}) {
        CAPTURE(v);
        CHECK(is_iso_date(v) == yuzu::shared::protection_date_ok(v));
    }
}
