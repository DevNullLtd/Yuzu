/**
 * test_outbound_retry_after.cpp -- PR 1.1c-1 (outbound REST engine): reading a vendor's request
 * to slow down (outbound_retry_after.hpp). Retry-After comes as delta-seconds or as an HTTP date
 * in one of three forms; the reader turns it into a delay in whole seconds and a fact: whether
 * that delay is longer than the life the request has left (the horizon). It never decides to
 * retry, wait or give up. Pure: `now` is passed in, nothing reads a clock, nothing is sent.
 *
 * Dates are written out as epoch seconds, never computed by the code under test. The anchor:
 * "Sun, 06 Nov 1994 08:49:37 GMT" is 784111777.
 *
 * It also covers the budget headers a pack declares (read_budget): a limit, a remaining count and
 * a reset in one of three forms, read as facts, with a duplicate or garbled header ignored.
 */
#include "outbound_retry_after.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "outbound_sweep_support.hpp"

using namespace yuzu::server::outbound;
using std::chrono::milliseconds;
using std::chrono::seconds;
using Clock = std::chrono::system_clock;

namespace {

constexpr std::int64_t kT0 = 784111777; // Sun, 06 Nov 1994 08:49:37 GMT

Clock::time_point at(std::int64_t epoch_seconds) {
    return Clock::time_point{seconds{epoch_seconds}};
}

/// `now` at `epoch_seconds`, a request that expires `life` later.
EvalContext ctx(std::int64_t epoch_seconds, seconds life = seconds{3600}) {
    return EvalContext{at(epoch_seconds), at(epoch_seconds) + life};
}

/// The delay of a value read at `now` = kT0 - 100 s (so a date equal to kT0 is 100 s away).
std::optional<std::int64_t> delay_of(const std::string& value, std::int64_t now = kT0 - 100) {
    const auto r = parse_retry_after(value, ctx(now));
    return r ? std::optional<std::int64_t>{r->delay.count()} : std::nullopt;
}

constexpr std::int64_t kSaturated = 366LL * 24 * 3600; // 31622400
constexpr std::int64_t kCap72h = 72LL * 3600;          // 259200

using Hdrs = std::vector<std::pair<std::string, std::string>>;

/// A declaration of the three conventional names, with the reset in `form`.
BudgetHeaders declared(ResetForm form = ResetForm::EpochSeconds) {
    BudgetHeaders d;
    d.limit = "X-RateLimit-Limit";
    d.remaining = "X-RateLimit-Remaining";
    d.reset = "X-RateLimit-Reset";
    d.form = form;
    return d;
}

/// The reading of `h` under `d`, `now` seconds after the epoch (a request with an hour to live).
std::optional<BudgetReading> budget(const Hdrs& h, const BudgetHeaders& d = declared(),
                                    std::int64_t now = kT0) {
    return read_budget(d, h, ctx(now));
}

/// The reset, in whole seconds, of a reset header alone in `form` (nullopt when unreadable).
std::optional<std::int64_t> reset_of(const std::string& value, ResetForm form,
                                     std::int64_t now = kT0) {
    const auto r = budget({{"X-RateLimit-Reset", value}}, declared(form), now);
    if (!r || !r->reset_in)
        return std::nullopt;
    return r->reset_in->count();
}

/// A count header alone: the limit's number (nullopt when unreadable).
std::optional<std::int64_t> limit_of(const std::string& value) {
    const auto r = budget({{"X-RateLimit-Limit", value}});
    if (!r || !r->limit)
        return std::nullopt;
    return *r->limit;
}

} // namespace

TEST_CASE("T30 delta-seconds: 0, 120, leading zeros", "[outbound_retry_after]") {
    CHECK(delay_of("0") == 0);
    CHECK(delay_of("120") == 120);
    CHECK(delay_of("0000120") == 120);
    CHECK(delay_of("007") == 7);
    CHECK(delay_of("3600") == 3600);
    // Space and tab are trimmed at both ends.
    CHECK(delay_of(" 120") == 120);
    CHECK(delay_of("120 ") == 120);
    CHECK(delay_of("\t 120\t ") == 120);
    // The 128-byte limit is on the trimmed value: 127 zeros and a 5 is 128 bytes.
    CHECK(delay_of(std::string(127, '0') + "5") == 5);
    CHECK(delay_of("  " + std::string(127, '0') + "5  ") == 5);
    const auto r = parse_retry_after("120", ctx(kT0, seconds{3600}));
    REQUIRE(r.has_value());
    CHECK(r->delay == seconds{120});
    CHECK(r->horizon == seconds{3600});
    CHECK_FALSE(r->beyond_horizon);
}

TEST_CASE("T30 delta-seconds refusals: empty, sign, decimal, hex, inner space, trailing junk, "
          "comma list, over 128 bytes",
          "[outbound_retry_after]") {
    for (const char* bad :
         {"",     " ",    "\t",       "+5",  "-5",  "-0",          "1.5",
          "1.",   ".5",   "0x10",     "1e3", "1 2", "12a",         "a12",
          "120s", "120;", "\x01\x35", "5\r", "5\n", "\xEF\xBC\x95" /* a full-width five */}) {
        INFO("value: " << bad);
        CHECK_FALSE(delay_of(bad).has_value());
    }
    // A comma list is unreadable, whatever its members are.
    CHECK_FALSE(delay_of("120, 130").has_value());
    CHECK_FALSE(delay_of("120,130").has_value());
    CHECK_FALSE(delay_of("120,").has_value());
    CHECK_FALSE(delay_of(",120").has_value());
    CHECK_FALSE(delay_of("Sun, 06 Nov 1994 08:49:37 GMT, 120").has_value());
    CHECK_FALSE(delay_of("120, Sun, 06 Nov 1994 08:49:37 GMT").has_value());
    CHECK_FALSE(
        delay_of("Sun, 06 Nov 1994 08:49:37 GMT, Sun, 06 Nov 1994 08:49:37 GMT").has_value());
    // 129 bytes after the trim is over the limit, whatever it holds.
    CHECK_FALSE(delay_of(std::string(129, '0')).has_value());
    CHECK_FALSE(delay_of(std::string(128, '0') + "5").has_value());
    CHECK_FALSE(delay_of("  " + std::string(128, '0') + "5  ").has_value());
    CHECK_FALSE(delay_of(std::string(500, '1')).has_value());
    CHECK(delay_of(std::string(128, '0')) == 0);
}

TEST_CASE("T30 dates that contain a comma still parse: IMF-fixdate and RFC 850",
          "[outbound_retry_after]") {
    // now is 100 s before the date, so each parses to a delay of 100.
    CHECK(delay_of("Sun, 06 Nov 1994 08:49:37 GMT") == 100);
    CHECK(delay_of("Sunday, 06-Nov-94 08:49:37 GMT") == 100);
    CHECK(delay_of(" Sun, 06 Nov 1994 08:49:37 GMT\t") == 100);
}

TEST_CASE("T30 delta-seconds overflow saturates at 366 days and is beyond the horizon",
          "[outbound_retry_after]") {
    CHECK(delay_of("31622399") == kSaturated - 1);
    CHECK(delay_of("31622400") == kSaturated);
    CHECK(delay_of("31622401") == kSaturated);
    CHECK(delay_of("99999999999999999999999999999999") == kSaturated);
    CHECK(delay_of("9223372036854775807") == kSaturated);
    CHECK(delay_of("9223372036854775808") == kSaturated);
    CHECK(delay_of("18446744073709551616") == kSaturated);
    CHECK(delay_of(std::string(100, '9')) == kSaturated);
    const auto r = parse_retry_after("99999999999999999999999999999999", ctx(kT0));
    REQUIRE(r.has_value());
    CHECK(r->delay == kMaxRetryAfterSaturation);
    CHECK(r->beyond_horizon);
}

TEST_CASE("T30 IMF-fixdate: future, past gives 0, equal gives 0, rounds up",
          "[outbound_retry_after]") {
    const std::string date = "Sun, 06 Nov 1994 08:49:37 GMT";
    CHECK(delay_of(date, kT0 - 100) == 100);
    CHECK(delay_of(date, kT0 - 1) == 1);
    CHECK(delay_of(date, kT0) == 0);     // equal to now
    CHECK(delay_of(date, kT0 + 1) == 0); // in the past
    CHECK(delay_of(date, kT0 + 86400LL * 365) == 0);
    CHECK(delay_of(date, 0) == kSaturated); // 1994 seen from 1970 is far over 366 days
    // A date a day or more out is not clamped to the request life (only to 366 days).
    CHECK(delay_of(date, kT0 - 86400) == 86400);
    CHECK(delay_of(date, kT0 - 40000000) == kSaturated);
    // The delay rounds up to a whole second, so a retry is never early: now is 1.5 s before the
    // date gives 2, 0.25 s before gives 1, a date 0.5 s in the past gives 0.
    const auto at_ms = [&](std::int64_t ms_before) {
        const auto now = at(kT0) - milliseconds{ms_before};
        const auto r = parse_retry_after(date, EvalContext{now, now + seconds{3600}});
        return r ? std::optional<std::int64_t>{r->delay.count()} : std::nullopt;
    };
    CHECK(at_ms(1500) == 2);
    CHECK(at_ms(1000) == 1);
    CHECK(at_ms(250) == 1);
    CHECK(at_ms(1) == 1);
    CHECK(at_ms(0) == 0);
    CHECK(at_ms(-500) == 0);
    // A date far in the future (year 9999) is read without overflow and saturates.
    CHECK(delay_of("Fri, 31 Dec 9999 23:59:59 GMT") == kSaturated);
    // Leap day: 1996 had one, 1995 did not.
    CHECK(delay_of("Thu, 29 Feb 1996 00:00:00 GMT", 825552000 - 60) == 60);
    CHECK_FALSE(delay_of("Wed, 29 Feb 1995 00:00:00 GMT").has_value());
}

TEST_CASE("T30 RFC 850: two-digit year pivot", "[outbound_retry_after]") {
    // now = 2026-12-14 00:00:00 GMT (1797206400). A two-digit year more than 50 years after now
    // is the most recent past year with those digits.
    const std::int64_t now = 1797206400;
    CHECK(delay_of("Sunday, 20-Dec-26 00:00:00 GMT", now) == 518400); // 2026, six days out
    CHECK(delay_of("Sunday, 20-Dec-26 00:00:00 GMT", now + 518400) == 0);
    // 2076-12-14 00:00:00 is exactly 50 years out: not more than 50, so it is 2076 (saturates).
    CHECK(delay_of("Monday, 14-Dec-76 00:00:00 GMT", now) == kSaturated);
    // One second later it is more than 50 years out, so it is 1976 (in the past).
    CHECK(delay_of("Monday, 14-Dec-76 00:00:01 GMT", now) == 0);
    CHECK(delay_of("Tuesday, 15-Dec-76 00:00:00 GMT", now) == 0);
    CHECK(delay_of("Tuesday, 01-Jan-80 00:00:00 GMT", now) == 0);          // 1980, not 2080
    CHECK(delay_of("Tuesday, 01-Jan-30 00:00:00 GMT", now) == kSaturated); // 2030
    CHECK(delay_of("Monday, 01-Jan-00 00:00:00 GMT", now) == 0);           // 2000
    // In a 1996 "now" the digits 96 are 1996, and 29 Feb 1996 exists: 60 s away.
    CHECK(delay_of("Thursday, 29-Feb-96 00:00:00 GMT", 825552000 - 60) == 60);
    // 29 Feb in a two-digit year whose chosen year is not a leap year is refused: 2026-12-14
    // reads 95 as 1995 (2095 is more than 50 years out).
    CHECK_FALSE(delay_of("Wednesday, 29-Feb-95 00:00:00 GMT", now).has_value());
    // A "now" of 2090-06-01 00:00:00 GMT (3799958400): 01-Jan-39 is 2139, less than 50 years out,
    // so it is not more than 50 years ahead and is read as 2139 (saturates); 01-Jan-41 would be
    // 2141, more than 50 years out, so it is 2041 (in the past).
    CHECK(delay_of("Sunday, 01-Jan-39 00:00:00 GMT", 3799958400) == kSaturated);
    CHECK(delay_of("Monday, 01-Jan-41 00:00:00 GMT", 3799958400) == 0);
    // The anchor in 1994 reads as 1994.
    CHECK(delay_of("Sunday, 06-Nov-94 08:49:37 GMT", kT0 - 100) == 100);
}

TEST_CASE("T30 RFC 850: a two-digit year late in a century is read in the next century",
          "[outbound_retry_after]") {
    // RFC 9110 5.6.7: a date that appears more than 50 years ahead is the most recent past year
    // with the same last two digits; otherwise it is the year ahead. Epoch values are written out.
    // now = 2099-12-14 00:00:00 GMT (4100889600).
    const std::int64_t now = 4100889600;
    CHECK(delay_of("Friday, 01-Jan-00 00:00:00 GMT", now) ==
          1555200); // 2100, 18 days out, not 2000
    CHECK(delay_of("Friday, 01-Jan-01 00:00:00 GMT", now) == kSaturated); // 2101, not 2001
    CHECK(delay_of("Sunday, 14-Dec-49 00:00:00 GMT", now) == kSaturated); // 2149, exactly 50 years
    CHECK(delay_of("Sunday, 14-Dec-49 00:00:01 GMT", now) == 0); // 2149 is over 50 years out: 2049
    CHECK(delay_of("Saturday, 31-Dec-99 00:00:00 GMT", now) == 1468800); // 2099, 17 days out
    // 29 Feb: 2104 is a leap year within 50 years; 2100 is not a leap year and is within 50 years,
    // so the date does not exist and is refused (it is not read as 2000).
    CHECK(delay_of("Sunday, 29-Feb-04 00:00:00 GMT", now) == kSaturated);
    CHECK_FALSE(delay_of("Sunday, 29-Feb-00 00:00:00 GMT", now).has_value());
    // 2100-02-29 does not exist. With now = 2050-01-15 (2525817600) the limit is 2100-01-15, so
    // 29 Feb 2100 would be after it and the digits are read as 2000 (a leap year). With now =
    // 2050-03-15 (2530915200) the limit is after 1 Mar 2100, so the date is within it and is
    // refused.
    CHECK(delay_of("Tuesday, 29-Feb-00 00:00:00 GMT", 2525817600) == 0);
    CHECK_FALSE(delay_of("Tuesday, 29-Feb-00 00:00:00 GMT", 2530915200).has_value());
    // From 2026, 2100 is more than 50 years out, so 29-Feb-00 is 2000 (a leap year).
    CHECK(delay_of("Tuesday, 29-Feb-00 00:00:00 GMT", 1797206400) == 0);
    // now = 2080-06-15 00:00:00 GMT (3485635200).
    const std::int64_t later = 3485635200;
    CHECK(delay_of("Friday, 01-Jan-01 00:00:00 GMT", later) == kSaturated); // 2101, not 2001
    CHECK(delay_of("Friday, 15-Jun-30 00:00:00 GMT", later) ==
          kSaturated);                                             // 2130, exactly 50 years
    CHECK(delay_of("Friday, 15-Jun-30 00:00:01 GMT", later) == 0); // 2030
    CHECK(delay_of("Friday, 31-Dec-99 00:00:00 GMT", later) == kSaturated); // 2099, not 2199
    // now = 2051-01-01 00:00:00 GMT (2556144000): the first now at which the old reading (always
    // the current century) is wrong for 01-Jan-01; for 01-Jan-00 it is wrong from 2050-01-01.
    CHECK(delay_of("Friday, 01-Jan-01 00:00:00 GMT", 2556144000) == kSaturated); // 2101, 50 years
    CHECK(delay_of("Friday, 01-Jan-01 00:00:01 GMT", 2556144000) == 0); // 2101 is over 50 years out
}

TEST_CASE("T30 asctime: padded and unpadded day", "[outbound_retry_after]") {
    CHECK(delay_of("Sun Nov  6 08:49:37 1994") == 100); // day 6 is padded with a space
    CHECK(delay_of("Wed Nov 16 08:49:37 1994", 784975777 - 60) == 60);
    CHECK(delay_of("Sun Nov 06 08:49:37 1994") == 100); // two digits is allowed for a one-digit day
    CHECK(delay_of(" Sun Nov  6 08:49:37 1994 ") == 100);
    // The wrong separators.
    CHECK_FALSE(delay_of("Sun Nov 6 08:49:37 1994").has_value());      // one space, one digit
    CHECK_FALSE(delay_of("Sun  Nov  6 08:49:37 1994").has_value());    // two spaces before month
    CHECK_FALSE(delay_of("Sun Nov  6 08:49:37 1994 GMT").has_value()); // asctime has no zone
    CHECK_FALSE(delay_of("Sun Nov  6 08:49:37 94").has_value());       // two-digit year
    CHECK_FALSE(delay_of("Sun, Nov  6 08:49:37 1994").has_value());
    CHECK_FALSE(delay_of("Sun Nov 66 08:49:37 1994").has_value());
    CHECK_FALSE(delay_of("Sun Nov  0 08:49:37 1994").has_value()); // day 0 does not exist
}

TEST_CASE("T30 date refusals: Feb 30, month name, hour 24, second 60, lowercase gmt, missing "
          "GMT, bad month or weekday name, weekday not matched is accepted",
          "[outbound_retry_after]") {
    for (const char* bad : {
             "Sun, 30 Feb 1994 08:49:37 GMT", // the date does not exist
             "Sun, 31 Apr 1994 08:49:37 GMT", // April has 30 days
             "Sun, 00 Nov 1994 08:49:37 GMT", // day 0
             "Sun, 32 Nov 1994 08:49:37 GMT",
             "Sun, 06 Nov 1994 24:49:37 GMT", // hour 24
             "Sun, 06 Nov 1994 08:60:37 GMT", // minute 60
             "Sun, 06 Nov 1994 08:49:60 GMT", // second 60 (a leap second) is unreadable
             "Sun, 06 Nov 1994 08:49:37 gmt", // the zone is the literal GMT
             "Sun, 06 Nov 1994 08:49:37 UTC",
             "Sun, 06 Nov 1994 08:49:37", // no zone
             "Sun, 06 Nov 1994 08:49:37 GMT+0",
             "Sun, 06 Nov 1994 08:49:37 GMT x",
             "Sun, 06 Nox 1994 08:49:37 GMT", // month name
             "Sun, 06 nov 1994 08:49:37 GMT", // names are case-sensitive
             "Sun, 06 NOV 1994 08:49:37 GMT",
             "Sux, 06 Nov 1994 08:49:37 GMT", // weekday name
             "sun, 06 Nov 1994 08:49:37 GMT",
             "Sunday, 06 Nov 1994 08:49:37 GMT", // a full weekday name needs the RFC 850 form
             "Sun, 06-Nov-94 08:49:37 GMT",      // an RFC 850 date under an abbreviated weekday
             "Sunday, 06-Nov-1994 08:49:37 GMT", // a four-digit year in the RFC 850 form
             "Sunday, 06-Nov-94 08:49:37 UTC",
             "Sun, 6 Nov 1994 08:49:37 GMT",   // day needs two digits
             "Sun,  06 Nov 1994 08:49:37 GMT", // a second space
             "Sun,06 Nov 1994 08:49:37 GMT",
             "Sun, 06 Nov 94 08:49:37 GMT",
             "Sun, 06 Nov 1994 8:49:37 GMT",
             "Sun, 06 Nov 1994 08:49 GMT",
             "Sun, 06 Nov 1994 08-49-37 GMT",
             "Sun, 06 Nov 1994 08:49:37 GMT\x01",
             "Sun, +6 Nov 1994 08:49:37 GMT",
             "Sun, 06 Nov 1994 0a:49:37 GMT",
             "Sun, 06 Nov 199a 08:49:37 GMT",
             "Sun, 06 Nov 1994 08:49:37 GMT\n",
             "Sun, 06 Nov -994 08:49:37 GMT",
             "Sun",
             "GMT",
         }) {
        INFO("value: " << bad);
        CHECK_FALSE(delay_of(bad).has_value());
    }
    // A weekday that is a valid name but does not match the date is accepted (6 Nov 1994 was a
    // Sunday).
    CHECK(delay_of("Mon, 06 Nov 1994 08:49:37 GMT") == 100);
    CHECK(delay_of("Monday, 06-Nov-94 08:49:37 GMT") == 100);
    CHECK(delay_of("Mon Nov  6 08:49:37 1994") == 100);
    // Every weekday and month name is accepted.
    for (const char* wd : {"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"})
        CHECK(delay_of(std::string(wd) + ", 06 Nov 1994 08:49:37 GMT") == 100);
    for (const char* wd :
         {"Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"})
        CHECK(delay_of(std::string(wd) + ", 06-Nov-94 08:49:37 GMT") == 100);
    // The epoch of the first day of each month of 1994 pins which month each name means: a "now"
    // 60 s before it gives a delay of 60.
    const std::vector<std::pair<const char*, std::int64_t>> months = {
        {"Jan", 757382400}, {"Feb", 760060800}, {"Mar", 762480000}, {"Apr", 765158400},
        {"May", 767750400}, {"Jun", 770428800}, {"Jul", 773020800}, {"Aug", 775699200},
        {"Sep", 778377600}, {"Oct", 780969600}, {"Nov", 783648000}, {"Dec", 786240000}};
    for (const auto& [m, first] : months) {
        INFO(m);
        CHECK(delay_of("Mon, 01 " + std::string(m) + " 1994 00:00:00 GMT", first - 60) == 60);
    }
}

TEST_CASE("T30 horizon: expires_at, the 72 h cap, floor 0 at and past expiry",
          "[outbound_retry_after]") {
    const auto horizon = [](seconds life) {
        return retry_horizon(ctx(kT0, life));
    };
    CHECK(horizon(seconds{3600}) == seconds{3600});
    CHECK(horizon(seconds{1}) == seconds{1});
    CHECK(horizon(seconds{72 * 3600}) == seconds{72 * 3600});
    CHECK(horizon(seconds{72 * 3600 + 1}) == seconds{72 * 3600});
    CHECK(horizon(seconds{1000 * 3600}) == seconds{72 * 3600});
    CHECK(horizon(seconds{0}) == seconds{0});  // at expiry
    CHECK(horizon(seconds{-1}) == seconds{0}); // past expiry
    CHECK(horizon(seconds{-86400 * 400}) == seconds{0});
    // The extremes of the clock are read without overflow.
    CHECK(retry_horizon(EvalContext{Clock::time_point::min(), Clock::time_point::max()}) ==
          seconds{72 * 3600});
    CHECK(retry_horizon(EvalContext{Clock::time_point::max(), Clock::time_point::min()}) ==
          seconds{0});
    CHECK(retry_horizon(EvalContext{Clock::time_point::max(), Clock::time_point::max()}) ==
          seconds{0});
    CHECK(retry_horizon(EvalContext{Clock::time_point::max() - seconds{100},
                                    Clock::time_point::max()}) == seconds{100});
    CHECK(retry_horizon(EvalContext{Clock::time_point::min(), Clock::time_point::min()}) ==
          seconds{0});
    // The horizon is the same in the parsed result.
    const auto r = parse_retry_after("5", ctx(kT0, seconds{7200}));
    REQUIRE(r.has_value());
    CHECK(r->horizon == seconds{7200});
}

TEST_CASE("T30 horizon truncates toward zero (B2): expires_at - now of 9.5 s gives horizon 9; "
          "delay 10 gives beyond_horizon true and delay 9 gives false; 0.5 s gives horizon 0 "
          "and delay 1 is beyond; -0.5 s gives horizon 0; 72 h + 0.5 s gives 72 h",
          "[outbound_retry_after]") {
    const auto with_life = [](milliseconds life) {
        return EvalContext{at(kT0), at(kT0) + life};
    };
    CHECK(retry_horizon(with_life(milliseconds{9500})) == seconds{9});
    CHECK(retry_horizon(with_life(milliseconds{9999})) == seconds{9});
    CHECK(retry_horizon(with_life(milliseconds{10000})) == seconds{10});
    const auto ten = parse_retry_after("10", with_life(milliseconds{9500}));
    REQUIRE(ten.has_value());
    CHECK(ten->horizon == seconds{9});
    CHECK(ten->beyond_horizon);
    const auto nine = parse_retry_after("9", with_life(milliseconds{9500}));
    REQUIRE(nine.has_value());
    CHECK_FALSE(nine->beyond_horizon);

    CHECK(retry_horizon(with_life(milliseconds{500})) == seconds{0});
    const auto one = parse_retry_after("1", with_life(milliseconds{500}));
    REQUIRE(one.has_value());
    CHECK(one->horizon == seconds{0});
    CHECK(one->beyond_horizon);
    const auto zero = parse_retry_after("0", with_life(milliseconds{500}));
    REQUIRE(zero.has_value());
    CHECK_FALSE(zero->beyond_horizon);

    CHECK(retry_horizon(with_life(milliseconds{-500})) == seconds{0});
    CHECK(retry_horizon(with_life(seconds{72 * 3600} + milliseconds{500})) == seconds{72 * 3600});
    CHECK(retry_horizon(with_life(seconds{72 * 3600} - milliseconds{500})) ==
          seconds{72 * 3600 - 1});
    // A sub-second `now`: expires_at - now is what counts, not each side truncated alone.
    const EvalContext frac{at(kT0) + milliseconds{900}, at(kT0) + milliseconds{10400}};
    CHECK(retry_horizon(frac) == seconds{9}); // 9.5 s
}

TEST_CASE("T30 beyond_horizon boundary: delay equal to horizon is false, one more is true",
          "[outbound_retry_after]") {
    const auto beyond = [](const std::string& v) {
        const auto r = parse_retry_after(v, ctx(kT0, seconds{100}));
        REQUIRE(r.has_value());
        return r->beyond_horizon;
    };
    CHECK_FALSE(beyond("99"));
    CHECK_FALSE(beyond("100"));
    CHECK(beyond("101"));
    CHECK(beyond("102"));
    CHECK_FALSE(beyond("0"));
    // A delay is not clamped to the horizon: it stays what the vendor asked for.
    const auto r = parse_retry_after("5000", ctx(kT0, seconds{100}));
    REQUIRE(r.has_value());
    CHECK(r->delay == seconds{5000});
    CHECK(r->horizon == seconds{100});
    // At and past expiry the horizon is 0, so a delay of 0 is not beyond and 1 is.
    const auto past = parse_retry_after("0", ctx(kT0, seconds{-10}));
    REQUIRE(past.has_value());
    CHECK_FALSE(past->beyond_horizon);
    const auto past1 = parse_retry_after("1", ctx(kT0, seconds{-10}));
    REQUIRE(past1.has_value());
    CHECK(past1->beyond_horizon);
}

TEST_CASE("T30 read_throttle: largest of several, name ignoring case, junk ignored, none "
          "readable gives nullopt",
          "[outbound_retry_after]") {
    using Headers = std::vector<std::pair<std::string, std::string>>;
    const auto read = [](const Headers& h) {
        const auto r = read_throttle(ThrottleSource::RetryAfter, h, ctx(kT0 - 100));
        return r ? std::optional<std::int64_t>{r->delay.count()} : std::nullopt;
    };
    CHECK(read({{"Retry-After", "30"}}) == 30);
    CHECK(read({{"retry-after", "30"}}) == 30);
    CHECK(read({{"RETRY-AFTER", "30"}}) == 30);
    CHECK(read({{"Retry-After", "30"}, {"retry-after", "120"}, {"X-Other", "999"}}) == 120);
    CHECK(read({{"Retry-After", "120"}, {"Retry-After", "30"}}) == 120);
    // A readable value wins over an unreadable one, whatever the order.
    CHECK(read({{"Retry-After", "junk"}, {"Retry-After", "30"}}) == 30);
    CHECK(read({{"Retry-After", "30"}, {"Retry-After", "junk"}}) == 30);
    CHECK(read({{"Retry-After", "30"}, {"Retry-After", "120, 130"}}) == 30);
    // A date and a number compete on delay: the date is 100 s out.
    CHECK(read({{"Retry-After", "30"}, {"Retry-After", "Sun, 06 Nov 1994 08:49:37 GMT"}}) == 100);
    CHECK(read({{"Retry-After", "400"}, {"Retry-After", "Sun, 06 Nov 1994 08:49:37 GMT"}}) == 400);
    // None readable, or none present.
    CHECK_FALSE(read({}).has_value());
    CHECK_FALSE(read({{"Retry-After", "junk"}}).has_value());
    CHECK_FALSE(read({{"Retry-After", ""}, {"Retry-After", "-1"}}).has_value());
    CHECK_FALSE(read({{"X-Other", "30"}}).has_value());
    // Only the exact name counts: a longer or shorter name, a name with a space.
    CHECK_FALSE(read({{"Retry-After-X", "30"}}).has_value());
    CHECK_FALSE(read({{"Retry-Afte", "30"}}).has_value());
    CHECK_FALSE(read({{"Retry-After ", "30"}}).has_value());
    CHECK_FALSE(read({{"X-Retry-After", "30"}}).has_value());
    // The result carries the horizon of the context.
    const Headers h{{"Retry-After", "500"}};
    const auto r = read_throttle(ThrottleSource::RetryAfter, h, ctx(kT0, seconds{200}));
    REQUIRE(r.has_value());
    CHECK(r->delay == seconds{500});
    CHECK(r->horizon == seconds{200});
    CHECK(r->beyond_horizon);
}

TEST_CASE("T-SWEEP throttle source: every source reads", "[outbound_retry_after]") {
    const std::vector<std::pair<std::string, std::string>> h{{"Retry-After", "42"}};
    const auto failed = test::sweep_failures<ThrottleSource>([&](ThrottleSource s) {
        const auto r = read_throttle(s, h, ctx(kT0));
        return r.has_value() && r->delay == seconds{42};
    });
    CHECK(failed.empty());
    // The sweep covers every enumerator the registry has.
    STATIC_REQUIRE(static_cast<std::size_t>(ThrottleSource::kCount) == 1);
}

TEST_CASE("T-THR throttle source: unreadable and absent", "[outbound_retry_after]") {
    const std::vector<std::pair<std::string, std::string>> absent{{"X-Other", "42"}};
    const std::vector<std::pair<std::string, std::string>> junk{{"Retry-After", "soon"}};
    const std::vector<std::pair<std::string, std::string>> good{{"Retry-After", "42"}};
    CHECK_FALSE(read_throttle(ThrottleSource::RetryAfter, absent, ctx(kT0)).has_value());
    CHECK_FALSE(read_throttle(ThrottleSource::RetryAfter, junk, ctx(kT0)).has_value());
    // kCount and a value outside the enum read nothing, however good the headers.
    CHECK_FALSE(read_throttle(ThrottleSource::kCount, good, ctx(kT0)).has_value());
    CHECK_FALSE(read_throttle(static_cast<ThrottleSource>(77), good, ctx(kT0)).has_value());
    CHECK_FALSE(read_throttle(static_cast<ThrottleSource>(255), good, ctx(kT0)).has_value());
}

TEST_CASE("contract rows: the Retry-After table is complete and names real tests",
          "[outbound_retry_after]") {
    STATIC_REQUIRE(rows_complete<ThrottleSource>(kRowsThrottleSource));
    REQUIRE(std::size(kRowsThrottleSource) == 1);
    CHECK(kRowsThrottleSource[0].positive_test == "T-SWEEP throttle source: every source reads");
    CHECK(kRowsThrottleSource[0].negative_test == "T-THR throttle source: unreadable and absent");
}

// --- declared budget headers -----------------------------------------------------------------

TEST_CASE("T-BUD read_budget: limit, remaining and an epoch reset are read together",
          "[outbound_retry_after]") {
    const Hdrs h{{"X-RateLimit-Limit", "100"},
                 {"X-RateLimit-Remaining", "7"},
                 {"X-RateLimit-Reset", std::to_string(kT0 + 90)},
                 {"X-Other", "9"}};
    const auto r = budget(h);
    REQUIRE(r.has_value());
    REQUIRE(r->limit.has_value());
    REQUIRE(r->remaining.has_value());
    REQUIRE(r->reset_in.has_value());
    CHECK(*r->limit == 100);
    CHECK(*r->remaining == 7);
    CHECK(*r->reset_in == seconds{90});
    // Each field alone: only that field is set.
    const auto only_limit = budget({{"X-RateLimit-Limit", "5"}});
    REQUIRE(only_limit.has_value());
    CHECK(only_limit->limit == 5);
    CHECK_FALSE(only_limit->remaining.has_value());
    CHECK_FALSE(only_limit->reset_in.has_value());
    const auto only_remaining = budget({{"X-RateLimit-Remaining", "0"}});
    REQUIRE(only_remaining.has_value());
    CHECK(only_remaining->remaining == 0);
    CHECK_FALSE(only_remaining->limit.has_value());
    const auto only_reset = budget({{"X-RateLimit-Reset", std::to_string(kT0 + 3)}});
    REQUIRE(only_reset.has_value());
    CHECK(only_reset->reset_in == seconds{3});
    CHECK_FALSE(only_reset->limit.has_value());
    CHECK_FALSE(only_reset->remaining.has_value());
}

TEST_CASE("T-BUD read_budget: nothing declared, absent or unreadable gives no reading",
          "[outbound_retry_after]") {
    CHECK_FALSE(budget({}).has_value());
    CHECK_FALSE(budget({{"X-Other", "1"}, {"Retry-After", "30"}}).has_value());
    // A header that is present but unreadable is not a reading.
    CHECK_FALSE(budget({{"X-RateLimit-Limit", "many"}, {"X-RateLimit-Reset", "soon"}}).has_value());
    // A declaration that names nothing reads nothing, whatever the headers hold; an empty name
    // never matches a header of an empty name.
    const BudgetHeaders none;
    CHECK_FALSE(budget({{"X-RateLimit-Limit", "5"}, {"", "5"}}, none).has_value());
    // A name that only looks like a declared one is not it.
    CHECK_FALSE(budget({{"X-RateLimit-Limit ", "5"}}).has_value());
    CHECK_FALSE(budget({{"X-RateLimit-Limits", "5"}}).has_value());
    CHECK_FALSE(budget({{"X-RateLimit-Limi", "5"}}).has_value());
    CHECK_FALSE(budget({{"Y-X-RateLimit-Limit", "5"}}).has_value());
}

TEST_CASE("T-BUD read_budget: a header name is found in any letter case",
          "[outbound_retry_after]") {
    const auto r = budget({{"x-ratelimit-limit", "10"},
                           {"X-RATELIMIT-REMAINING", "4"},
                           {"X-Ratelimit-Reset", std::to_string(kT0 + 5)}});
    REQUIRE(r.has_value());
    CHECK(r->limit == 10);
    CHECK(r->remaining == 4);
    CHECK(r->reset_in == seconds{5});
    // The declared name is compared without regard to case too.
    BudgetHeaders d;
    d.limit = "x-ratelimit-limit";
    const auto lower = budget({{"X-RateLimit-Limit", "3"}}, d);
    REQUIRE(lower.has_value());
    CHECK(lower->limit == 3);
}

TEST_CASE("T-BUD read_budget: a count is digits only, held at the bound",
          "[outbound_retry_after]") {
    CHECK(limit_of("0") == 0);
    CHECK(limit_of("1") == 1);
    CHECK(limit_of("007") == 7);
    CHECK(limit_of("999999999") == 999999999);
    CHECK(limit_of("1000000000") == kMaxBudgetCount);
    CHECK(limit_of("1000000001") == kMaxBudgetCount);
    CHECK(limit_of("99999999999999999999999999") == kMaxBudgetCount);
    CHECK(limit_of(std::string(100, '9')) == kMaxBudgetCount);
    // SP and HTAB are trimmed at both ends.
    CHECK(limit_of(" 5") == 5);
    CHECK(limit_of("5 ") == 5);
    CHECK(limit_of("\t 5\t ") == 5);
    // The 128-byte limit is on the trimmed value.
    CHECK(limit_of(std::string(127, '0') + "5") == 5);
    CHECK(limit_of("  " + std::string(127, '0') + "5  ") == 5);
    CHECK_FALSE(limit_of(std::string(128, '0') + "5").has_value());
    CHECK_FALSE(limit_of(std::string(129, '0')).has_value());
    for (const char* bad : {"", " ", "\t", "-1", "+1", "1.5", "1e3", "0x10", "12a", "a12", "1 2",
                            "1,2", "5\r", "5\n", "\xEF\xBC\x95" /* a full-width five */})
        CHECK_FALSE(limit_of(bad).has_value());
    // The remaining count reads the same way.
    const auto r = budget({{"X-RateLimit-Remaining", "1000000001"}});
    REQUIRE(r.has_value());
    CHECK(r->remaining == kMaxBudgetCount);
    CHECK_FALSE(budget({{"X-RateLimit-Remaining", "-3"}}).has_value());
}

TEST_CASE("T-BUD read_budget: a header sent more than once is unreadable",
          "[outbound_retry_after]") {
    // Two values of one name: that field is absent, whichever they are and in any letter case.
    CHECK_FALSE(budget({{"X-RateLimit-Limit", "5"}, {"X-RateLimit-Limit", "9"}}).has_value());
    CHECK_FALSE(budget({{"X-RateLimit-Limit", "5"}, {"x-ratelimit-limit", "5"}}).has_value());
    CHECK_FALSE(budget({{"X-RateLimit-Limit", "5"}, {"X-RateLimit-Limit", "junk"}}).has_value());
    CHECK_FALSE(
        budget({{"X-RateLimit-Remaining", "1"}, {"X-RateLimit-Remaining", "1"}}).has_value());
    CHECK_FALSE(budget({{"X-RateLimit-Reset", std::to_string(kT0 + 5)},
                        {"X-RateLimit-Reset", std::to_string(kT0 + 6)}})
                    .has_value());
    // The other fields are still read.
    const auto r = budget({{"X-RateLimit-Limit", "5"},
                           {"X-RateLimit-Limit", "9"},
                           {"X-RateLimit-Remaining", "2"},
                           {"X-RateLimit-Reset", std::to_string(kT0 + 8)}});
    REQUIRE(r.has_value());
    CHECK_FALSE(r->limit.has_value());
    CHECK(r->remaining == 2);
    CHECK(r->reset_in == seconds{8});
    // An unreadable value in one field leaves the others alone.
    const auto partial = budget({{"X-RateLimit-Limit", "many"}, {"X-RateLimit-Remaining", "3"}});
    REQUIRE(partial.has_value());
    CHECK_FALSE(partial->limit.has_value());
    CHECK(partial->remaining == 3);
}

TEST_CASE("T-BUD read_budget: an epoch reset is the time from now, held between 0 and 366 days",
          "[outbound_retry_after]") {
    const auto E = ResetForm::EpochSeconds;
    CHECK(reset_of(std::to_string(kT0 + 90), E) == 90);
    CHECK(reset_of(std::to_string(kT0 + 1), E) == 1);
    CHECK(reset_of(std::to_string(kT0), E) == 0);     // equal to now
    CHECK(reset_of(std::to_string(kT0 - 1), E) == 0); // in the past
    CHECK(reset_of("0", E) == 0);
    CHECK(reset_of("0000" + std::to_string(kT0 + 4), E) == 4); // leading zeros
    // Not cut at 72 hours: a reset further away than the horizon reads as further than it.
    CHECK(reset_of(std::to_string(kT0 + kCap72h + 1), E) == kCap72h + 1);
    CHECK(reset_of(std::to_string(kT0 + 80 * 3600), E) == 80 * 3600);
    // Held at 366 days, however far the reset is, as Retry-After is.
    CHECK(reset_of(std::to_string(kT0 + kSaturated - 1), E) == kSaturated - 1);
    CHECK(reset_of(std::to_string(kT0 + kSaturated), E) == kSaturated);
    CHECK(reset_of(std::to_string(kT0 + kSaturated + 1), E) == kSaturated);
    CHECK(reset_of("99999999999999999999999999999999", E) == kSaturated);
    CHECK(reset_of(std::string(128, '9'), E) == kSaturated);
    // A time in milliseconds is read as the far future and held at the cap.
    CHECK(reset_of(std::to_string((kT0 + 5) * 1000), E) == kSaturated);
    // The seconds from now are measured from `now` cut toward negative infinity to a whole second.
    const auto frac = [&](std::int64_t reset, milliseconds into) {
        const EvalContext c{at(kT0) + into, at(kT0) + into + seconds{3600}};
        const auto r =
            read_budget(declared(), Hdrs{{"X-RateLimit-Reset", std::to_string(reset)}}, c);
        return r && r->reset_in ? std::optional<std::int64_t>{r->reset_in->count()} : std::nullopt;
    };
    CHECK(frac(kT0 + 10, milliseconds{0}) == 10);
    CHECK(frac(kT0 + 10, milliseconds{900}) == 10);
    CHECK(frac(kT0 + 10, milliseconds{-100}) == 11);
    CHECK(frac(kT0, milliseconds{-500}) == 1);
    CHECK(frac(kT0, milliseconds{500}) == 0);
    // A reset that is not digits is unreadable.
    for (const char* bad : {"", "-5", "+5", "1.5", "5s", "soon", "Sun, 06 Nov 1994 08:49:37 GMT"})
        CHECK_FALSE(reset_of(bad, E).has_value());
    CHECK_FALSE(reset_of(std::string(129, '1'), E).has_value());
}

TEST_CASE("T-BUD read_budget: a delta reset is whole seconds, held at 366 days",
          "[outbound_retry_after]") {
    const auto D = ResetForm::DeltaSeconds;
    CHECK(reset_of("0", D) == 0);
    CHECK(reset_of("30", D) == 30);
    CHECK(reset_of("0030", D) == 30);
    CHECK(reset_of(" 30 ", D) == 30);
    CHECK(reset_of(std::to_string(kCap72h), D) == kCap72h);
    CHECK(reset_of(std::to_string(kCap72h + 1), D) == kCap72h + 1);
    CHECK(reset_of(std::to_string(kSaturated), D) == kSaturated);
    CHECK(reset_of(std::to_string(kSaturated + 1), D) == kSaturated);
    CHECK(reset_of("99999999999999999999999999999999", D) == kSaturated);
    for (const char* bad : {"", "-1", "+1", "1.5", "5s", "soon", "Sun, 06 Nov 1994 08:49:37 GMT"})
        CHECK_FALSE(reset_of(bad, D).has_value());
    CHECK_FALSE(reset_of(std::string(129, '1'), D).has_value());
    // The delta does not depend on the clock.
    CHECK(reset_of("30", D, 0) == 30);
    CHECK(reset_of("30", D, kT0 + 1000000) == 30);
}

TEST_CASE("T-BUD read_budget: a date reset reads the three date forms as Retry-After does",
          "[outbound_retry_after]") {
    const auto H = ResetForm::HttpDate;
    const std::int64_t now = kT0 - 100; // each date below is 100 s away
    CHECK(reset_of("Sun, 06 Nov 1994 08:49:37 GMT", H, now) == 100);
    CHECK(reset_of("Sunday, 06-Nov-94 08:49:37 GMT", H, now) == 100);
    CHECK(reset_of("Sun Nov  6 08:49:37 1994", H, now) == 100);
    CHECK(reset_of(" Sun, 06 Nov 1994 08:49:37 GMT\t", H, now) == 100);
    // At or before now is 0.
    CHECK(reset_of("Sun, 06 Nov 1994 08:49:37 GMT", H, kT0) == 0);
    CHECK(reset_of("Sun, 06 Nov 1994 08:49:37 GMT", H, kT0 + 1) == 0);
    // A date further away than 72 hours reads as that far; the hold is at 366 days, as in
    // Retry-After.
    CHECK(reset_of("Sun, 06 Nov 1994 08:49:37 GMT", H, kT0 - kCap72h) == kCap72h);
    CHECK(reset_of("Sun, 06 Nov 1994 08:49:37 GMT", H, kT0 - kCap72h - 1) == kCap72h + 1);
    CHECK(reset_of("Sun, 06 Nov 1994 08:49:37 GMT", H, kT0 - kCap72h + 1) == kCap72h - 1);
    CHECK(reset_of("Fri, 31 Dec 9999 23:59:59 GMT", H, kT0) == kSaturated);
    // The date rounds up to a whole second, as in Retry-After.
    const auto at_ms = [&](std::int64_t ms_before) {
        const auto n = at(kT0) - milliseconds{ms_before};
        const auto r =
            read_budget(declared(H), Hdrs{{"X-RateLimit-Reset", "Sun, 06 Nov 1994 08:49:37 GMT"}},
                        EvalContext{n, n + seconds{3600}});
        return r && r->reset_in ? std::optional<std::int64_t>{r->reset_in->count()} : std::nullopt;
    };
    CHECK(at_ms(1500) == 2);
    CHECK(at_ms(250) == 1);
    CHECK(at_ms(0) == 0);
    // Refusals: the same as Retry-After's date refusals; a number is not a date.
    for (const char* bad : {"", "120", "Sun, 30 Feb 1994 08:49:37 GMT",
                            "Sun, 06 Nov 1994 08:49:60 GMT", "Sun, 06 Nov 1994 08:49:37 UTC",
                            "sun, 06 Nov 1994 08:49:37 GMT", "Sun, 06 Nov 1994 08:49:37",
                            "Sun, 06 Nov 1994 08:49:37 GMT, Sun, 06 Nov 1994 08:49:37 GMT"})
        CHECK_FALSE(reset_of(bad, H, now).has_value());
    CHECK_FALSE(reset_of(std::string(129, 'x'), H, now).has_value());
    // The two readers agree on every date value.
    for (const char* v : {"Sun, 06 Nov 1994 08:49:37 GMT", "Sunday, 06-Nov-94 08:49:37 GMT",
                          "Sun Nov  6 08:49:37 1994", "Sun, 06 Nov 1994 08:49:37 GMT",
                          "Sun, 06 Nov 1994 08:47:37 GMT", "Wed, 29 Feb 1995 00:00:00 GMT"}) {
        for (const std::int64_t n : {kT0 - 100, kT0 - 7200, kT0 + 5}) {
            INFO(v << " at " << n);
            const auto retry = delay_of(v, n);
            const auto reset = reset_of(v, H, n);
            REQUIRE(retry.has_value() == reset.has_value());
            if (retry)
                CHECK(*reset == *retry);
        }
    }
}

TEST_CASE("T-BUD read_budget: a form outside the enum reads no reset", "[outbound_retry_after]") {
    const Hdrs h{{"X-RateLimit-Remaining", "3"}, {"X-RateLimit-Reset", "30"}};
    for (const ResetForm f :
         {ResetForm::kCount, static_cast<ResetForm>(77), static_cast<ResetForm>(255)}) {
        const auto r = budget(h, declared(f));
        REQUIRE(r.has_value());
        CHECK(r->remaining == 3);
        CHECK_FALSE(r->reset_in.has_value());
    }
    CHECK_FALSE(budget({{"X-RateLimit-Reset", "30"}}, declared(ResetForm::kCount)).has_value());
}

TEST_CASE("T-BUD read_budget: the scope is declared data and does not change the reading",
          "[outbound_retry_after]") {
    const Hdrs h{{"X-RateLimit-Remaining", "3"}, {"X-RateLimit-Reset", std::to_string(kT0 + 9)}};
    BudgetHeaders group = declared();
    BudgetHeaders definition = declared();
    group.scope = ThrottleScope::Group;
    definition.scope = ThrottleScope::Definition;
    const auto a = budget(h, group);
    const auto b = budget(h, definition);
    REQUIRE(a.has_value());
    REQUIRE(b.has_value());
    CHECK(a->remaining == b->remaining);
    CHECK(a->reset_in == b->reset_in);
}

TEST_CASE("T-SWEEP reset form: every form reads", "[outbound_retry_after]") {
    // 08:50:19 is 42 s after the anchor. One value per form, in enumerator order.
    const std::string values[] = {std::to_string(kT0 + 42), "42", "Sun, 06 Nov 1994 08:50:19 GMT"};
    REQUIRE(std::size(values) == static_cast<std::size_t>(ResetForm::kCount));
    const auto failed = test::sweep_failures<ResetForm>([&](ResetForm f) {
        const auto r =
            budget({{"X-RateLimit-Reset", values[static_cast<std::size_t>(f)]}}, declared(f), kT0);
        return r.has_value() && r->reset_in == seconds{42};
    });
    CHECK(failed.empty());
}

TEST_CASE("T-BUD reset form: unreadable and absent", "[outbound_retry_after]") {
    const auto failed = test::sweep_failures<ResetForm>([&](ResetForm f) {
        // Absent, empty and garbled each read no reset in every form.
        const bool absent = !budget({{"X-Other", "42"}}, declared(f)).has_value();
        const bool empty = !reset_of("", f).has_value();
        const bool garbled = !reset_of("soon", f).has_value();
        const bool doubled =
            !budget({{"X-RateLimit-Reset", "42"}, {"X-RateLimit-Reset", "42"}}, declared(f))
                 .has_value();
        return absent && empty && garbled && doubled;
    });
    CHECK(failed.empty());
    // kCount and a value outside the enum read nothing, however good the header.
    CHECK_FALSE(reset_of("42", ResetForm::kCount).has_value());
    CHECK_FALSE(reset_of("42", static_cast<ResetForm>(77)).has_value());
}

TEST_CASE("contract rows: the reset form table is complete and names real tests",
          "[outbound_retry_after]") {
    STATIC_REQUIRE(rows_complete<ResetForm>(kRowsResetForm));
    REQUIRE(std::size(kRowsResetForm) == 3);
    for (const auto& row : kRowsResetForm) {
        CHECK(row.positive_test == "T-SWEEP reset form: every form reads");
        CHECK(row.negative_test == "T-BUD reset form: unreadable and absent");
    }
}
