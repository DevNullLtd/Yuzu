/**
 * test_cert_budget.cpp -- the one certificate read budget of agents/shared/cert_budget.hpp. Pure: the clock is a
 * variable the test moves, the stop is a flag the test raises.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - step: not counting a step, or counting it after the refusal, fails the N-ok-N+1-refused case; skipping the
 *    deadline or the stop fails the two time cases; a refusal that is not sticky fails the stays-stopped cases.
 *  - objects and octets: charging the octets apart from the object, or comparing with > where >= is meant, fails
 *    the two exact-limit cases.
 *  - production limits: any of the six constants changed fails the pin case (the KDF three are not to move without
 *    a measurement, #9569).
 *  - production_budget: a deadline set by the factory fails the no-deadline case; a clock or stop not carried fails
 *    the carried case.
 *  - KDF: the per-call, total and safe limits each answer their own stop; a refused derivation that is charged, or
 *    a refusal that is not sticky, fails the KDF case.
 *  - reason table: a stop with no reason, or a reason outside the three table tokens, fails the table case.
 *  - nesting: closed through the production decoders, not stand-ins: a decoder that builds its own budget fails the
 *    cap-of-one case of signed_data_objects (test_certificates_scan.cpp) and the stopped-caller case of decode_ctl and
 *    decode_timestamp_token (test_cert_signed_relatives.cpp).
 *  - a stop or a clock that throws: a call that lets it out, or that is not recorded as a stop with the reason
 *    `deadline_exceeded`, fails the throwing case; a budget that can be copied or moved fails the trait case.
 */

#include <catch2/catch_test_macros.hpp>

#include <cert_budget.hpp>

#include <chrono>
#include <stdexcept>
#include <string_view>
#include <type_traits>

namespace cert = yuzu::shared::cert;

namespace {

using TimePoint = std::chrono::steady_clock::time_point;

/// A clock the test moves.
struct FakeClock {
    TimePoint now{};
    cert::Budget::Clock fn() {
        return [this] { return now; };
    }
};

cert::BudgetLimits small(std::uint64_t steps = 8, std::size_t objects = 4, std::uint64_t bytes = 100) {
    cert::BudgetLimits l;
    l.steps = steps;
    l.objects = objects;
    l.bytes = bytes;
    return l;
}

} // namespace

TEST_CASE("cert budget: a caps-only budget never stops on time", "[cert][budget]") {
    cert::Budget b(small(1000), {}, std::nullopt, {});
    for (int i = 0; i < 1000; ++i)
        REQUIRE(b.step());
    REQUIRE(b.ok());
    REQUIRE(b.stopped() == cert::BudgetStop::none);
}

TEST_CASE("cert budget: an expired deadline stops at the first step, on the injected clock", "[cert][budget]") {
    FakeClock clock;
    cert::Budget b(small(), clock.fn(), clock.now + std::chrono::seconds(5), {});
    REQUIRE(b.step());
    clock.now += std::chrono::seconds(5);
    REQUIRE_FALSE(b.step());
    REQUIRE(b.stopped() == cert::BudgetStop::deadline);
    // sticky: the clock going back does not revive it
    clock.now = {};
    REQUIRE_FALSE(b.step());
    REQUIRE_FALSE(b.admit_object(1));
    REQUIRE(b.stopped() == cert::BudgetStop::deadline);

    FakeClock late;
    late.now = TimePoint{} + std::chrono::seconds(10);
    cert::Budget past(small(), late.fn(), TimePoint{} + std::chrono::seconds(10), {});
    REQUIRE_FALSE(past.step());
    REQUIRE(past.steps() == 0);
}

TEST_CASE("cert budget: the stop callback stops it and it stays stopped", "[cert][budget]") {
    bool raised = false;
    cert::Budget b(small(), {}, std::nullopt, [&] { return raised; });
    REQUIRE(b.step());
    raised = true;
    REQUIRE_FALSE(b.step());
    REQUIRE(b.stopped() == cert::BudgetStop::stop);
    raised = false;
    REQUIRE_FALSE(b.step());
    REQUIRE_FALSE(b.admit_kdf(1));
    REQUIRE(b.stopped() == cert::BudgetStop::stop);
}

TEST_CASE("cert budget: N steps are read and the N+1th is refused", "[cert][budget]") {
    cert::Budget b(small(5), {}, std::nullopt, {});
    for (int i = 0; i < 5; ++i)
        REQUIRE(b.step());
    REQUIRE_FALSE(b.step());
    REQUIRE(b.stopped() == cert::BudgetStop::steps);
    REQUIRE(b.steps() == 5);
}

TEST_CASE("cert budget: kMaxCertsPerSource objects are admitted and one more is refused", "[cert][budget]") {
    cert::Budget b(cert::BudgetLimits{}, {}, std::nullopt, {});
    for (std::size_t i = 0; i < cert::kMaxCertsPerSource; ++i)
        REQUIRE(b.admit_object(1));
    REQUIRE(b.objects() == cert::kMaxCertsPerSource);
    REQUIRE_FALSE(b.admit_object(1));
    REQUIRE(b.stopped() == cert::BudgetStop::objects);
    REQUIRE(b.objects() == cert::kMaxCertsPerSource);
}

TEST_CASE("cert budget: octets totalling the limit are admitted and one more octet is refused", "[cert][budget]") {
    cert::Budget b(small(8, 10, 100), {}, std::nullopt, {});
    REQUIRE(b.admit_object(60));
    REQUIRE(b.admit_object(40));
    REQUIRE(b.bytes() == 100);
    REQUIRE_FALSE(b.admit_object(1));
    REQUIRE(b.stopped() == cert::BudgetStop::bytes);
    REQUIRE(b.objects() == 2);

    cert::Budget whole(small(8, 10, 100), {}, std::nullopt, {});
    REQUIRE_FALSE(whole.admit_object(101));
    REQUIRE(whole.objects() == 0);
}

TEST_CASE("cert budget: the production limits are pinned", "[cert][budget]") {
    STATIC_REQUIRE(cert::kMaxCertsPerSource == 4096);
    STATIC_REQUIRE(cert::kMaxDecodeSteps == 16'777'216);
    STATIC_REQUIRE(cert::kMaxDecodedBytes == 16u * 1024 * 1024);
    STATIC_REQUIRE(cert::kKdfMaxIterations == 1'000'000);
    STATIC_REQUIRE(cert::kKdfMaxTotalIterations == 3'000'000);
    STATIC_REQUIRE(cert::kKdfMaxEncryptedSafes == 16);
    STATIC_REQUIRE(cert::kScanKdfBudget == 64 * cert::kKdfMaxTotalIterations);
    STATIC_REQUIRE(cert::kScanKdfBudget == 192'000'000);

    const cert::BudgetLimits l;
    REQUIRE(l.steps == 16'777'216);
    REQUIRE(l.objects == 4096);
    REQUIRE(l.bytes == 16u * 1024 * 1024);
    REQUIRE(l.kdf_call == 1'000'000);
    REQUIRE(l.kdf_total == 3'000'000);
    REQUIRE(l.kdf_safes == 16);
    REQUIRE(l.kdf_scan_left == cert::kScanKdfBudget);
}

TEST_CASE("cert budget: production_budget carries the production limits and the stop, and stops for nothing else",
          "[cert][budget]") {
    bool raised = false;
    cert::Budget b = cert::production_budget([&] { return raised; });
    REQUIRE(b.limits().steps == cert::kMaxDecodeSteps);
    REQUIRE(b.limits().objects == cert::kMaxCertsPerSource);
    REQUIRE(b.limits().bytes == cert::kMaxDecodedBytes);
    REQUIRE(b.limits().kdf_call == cert::kKdfMaxIterations);

    REQUIRE(b.step());
    raised = true;
    REQUIRE_FALSE(b.step());
    REQUIRE(b.stopped() == cert::BudgetStop::stop);
}

TEST_CASE("cert budget: a derivation is admitted against the per-call, total and safe limits, then the stop",
          "[cert][budget]") {
    SECTION("one derivation over the per-call limit") {
        cert::Budget b(cert::BudgetLimits{}, {}, std::nullopt, {});
        REQUIRE(b.admit_kdf(cert::kKdfMaxIterations));
        REQUIRE_FALSE(b.admit_kdf(cert::kKdfMaxIterations + 1));
        REQUIRE(b.stopped() == cert::BudgetStop::kdf_call);
        REQUIRE(b.derivations() == 1);
        // sticky: a small derivation after the refusal is refused too
        REQUIRE_FALSE(b.admit_kdf(1));
        REQUIRE(b.derivations() == 1);
    }
    SECTION("the container's total") {
        cert::Budget b(cert::BudgetLimits{}, {}, std::nullopt, {});
        REQUIRE(b.admit_kdf(1'000'000));
        REQUIRE(b.admit_kdf(1'000'000));
        REQUIRE(b.admit_kdf(1'000'000));
        REQUIRE_FALSE(b.admit_kdf(1));
        REQUIRE(b.stopped() == cert::BudgetStop::kdf_total);
        REQUIRE(b.derivations() == 3);
    }
    SECTION("the scan's remainder, asked after the container's total") {
        cert::BudgetLimits limits;
        limits.kdf_scan_left = 2'500'000; // the scan has spent all but 2.5 million units of its budget
        cert::Budget b(limits, {}, std::nullopt, {});
        REQUIRE(b.admit_kdf(1'000'000));
        REQUIRE(b.admit_kdf(1'000'000));
        REQUIRE(b.kdf_spent() == 2'000'000);
        REQUIRE_FALSE(b.admit_kdf(500'001)); // within the container's total, over what the scan has left
        REQUIRE(b.stopped() == cert::BudgetStop::kdf_scan);
        REQUIRE(b.derivations() == 2);
        REQUIRE(b.kdf_spent() == 2'000'000); // a refused derivation is not charged
        REQUIRE_FALSE(b.admit_kdf(1));       // sticky
        // the scan's remainder reached exactly, the container's total with room left: the scan's is the refusal
        cert::Budget both(limits, {}, std::nullopt, {});
        REQUIRE(both.admit_kdf(1'000'000));
        REQUIRE(both.admit_kdf(1'000'000));
        REQUIRE(both.admit_kdf(500'000));
        REQUIRE_FALSE(both.admit_kdf(1));
        REQUIRE(both.stopped() == cert::BudgetStop::kdf_scan);
        cert::BudgetLimits wide;
        wide.kdf_scan_left = cert::kScanKdfBudget;
        cert::Budget total(wide, {}, std::nullopt, {});
        REQUIRE(total.admit_kdf(1'000'000));
        REQUIRE(total.admit_kdf(1'000'000));
        REQUIRE(total.admit_kdf(1'000'000));
        REQUIRE_FALSE(total.admit_kdf(1));
        REQUIRE(total.stopped() == cert::BudgetStop::kdf_total);
        // one derivation over its own limit is kdf_call whatever is left of the scan
        cert::Budget call(limits, {}, std::nullopt, {});
        REQUIRE_FALSE(call.admit_kdf(cert::kKdfMaxIterations + 1));
        REQUIRE(call.stopped() == cert::BudgetStop::kdf_call);
    }
    SECTION("a derivation over two limits is refused by the first of them: the call, the container's total, the scan, the safes, the stop") {
        cert::Budget call_and_total(cert::BudgetLimits{}, {}, std::nullopt, {}); // 3,000,001 is over the call limit and the total
        REQUIRE_FALSE(call_and_total.admit_kdf(cert::kKdfMaxTotalIterations + 1));
        REQUIRE(call_and_total.stopped() == cert::BudgetStop::kdf_call);

        cert::BudgetLimits spent;
        spent.kdf_scan_left = 2'500'000;
        cert::Budget total_and_scan(spent, {}, std::nullopt, {}); // 500,001 is over the total's 500,000 left and the scan's none
        REQUIRE(total_and_scan.admit_kdf(1'000'000));
        REQUIRE(total_and_scan.admit_kdf(1'000'000));
        REQUIRE(total_and_scan.admit_kdf(500'000));
        REQUIRE_FALSE(total_and_scan.admit_kdf(500'001));
        REQUIRE(total_and_scan.stopped() == cert::BudgetStop::kdf_total);

        cert::Budget call_and_scan = cert::production_budget({}, 0); // over the call limit, and the scan has nothing left
        REQUIRE_FALSE(call_and_scan.admit_kdf(cert::kKdfMaxIterations + 1));
        REQUIRE(call_and_scan.stopped() == cert::BudgetStop::kdf_call);

        cert::BudgetLimits few;
        few.kdf_scan_left = cert::kKdfMaxEncryptedSafes;
        cert::Budget scan_and_safes(few, {}, std::nullopt, {}); // the seventeenth safe: the scan has none left, and so do the safes
        for (std::size_t i = 0; i < cert::kKdfMaxEncryptedSafes; ++i)
            REQUIRE(scan_and_safes.admit_kdf(1, cert::KdfUse::safe));
        REQUIRE_FALSE(scan_and_safes.admit_kdf(1, cert::KdfUse::safe));
        REQUIRE(scan_and_safes.stopped() == cert::BudgetStop::kdf_scan);

        cert::Budget limit_and_stop(cert::BudgetLimits{}, {}, std::nullopt, [] { return true; }); // over the call limit with the stop up
        REQUIRE_FALSE(limit_and_stop.admit_kdf(cert::kKdfMaxIterations + 1));
        REQUIRE(limit_and_stop.stopped() == cert::BudgetStop::kdf_call);
    }
    SECTION("a scan with nothing left refuses the first derivation") {
        cert::Budget b = cert::production_budget({}, 0);
        REQUIRE_FALSE(b.admit_kdf(1));
        REQUIRE(b.stopped() == cert::BudgetStop::kdf_scan);
        REQUIRE(cert::budget_reason(b.stopped()) == "walk_budget");
        REQUIRE(b.kdf_spent() == 0);
    }
    SECTION("the encrypted-safe count") {
        cert::Budget b(cert::BudgetLimits{}, {}, std::nullopt, {});
        for (std::size_t i = 0; i < cert::kKdfMaxEncryptedSafes; ++i)
            REQUIRE(b.admit_kdf(1, cert::KdfUse::safe));
        REQUIRE_FALSE(b.admit_kdf(1, cert::KdfUse::safe));
        REQUIRE(b.stopped() == cert::BudgetStop::kdf_safes);
    }
    SECTION("a check is not a safe") {
        cert::Budget b(cert::BudgetLimits{}, {}, std::nullopt, {});
        for (std::size_t i = 0; i < cert::kKdfMaxEncryptedSafes + 4; ++i)
            REQUIRE(b.admit_kdf(1));
        REQUIRE(b.ok());
    }
    SECTION("the stop is asked after the limits and a refused derivation is not charged") {
        bool raised = true;
        cert::Budget b(cert::BudgetLimits{}, {}, std::nullopt, [&] { return raised; });
        REQUIRE_FALSE(b.admit_kdf(1));
        REQUIRE(b.stopped() == cert::BudgetStop::stop);
        REQUIRE(b.derivations() == 0);
    }
}

TEST_CASE("cert budget: halted asks the stop and the deadline without charging a step", "[cert][budget]") {
    bool raised = false;
    cert::Budget b(cert::BudgetLimits{}, {}, std::nullopt, [&] { return raised; });
    REQUIRE_FALSE(b.halted());
    REQUIRE(b.steps() == 0);
    raised = true;
    REQUIRE(b.halted());
    REQUIRE(b.stopped() == cert::BudgetStop::stop);
    raised = false;
    REQUIRE(b.halted()); // sticky
}

TEST_CASE("cert budget: every stop has a reason and the reasons are the table tokens", "[cert][budget]") {
    using S = cert::BudgetStop;
    REQUIRE(cert::budget_reason(S::none).empty());
    for (S s : {S::deadline, S::stop}) {
        REQUIRE(cert::budget_reason(s) == "deadline_exceeded");
    }
    for (S s : {S::steps, S::objects, S::bytes, S::memory, S::kdf_total, S::kdf_safes}) {
        REQUIRE(cert::budget_reason(s) == "resource_exhausted");
    }
    REQUIRE(cert::budget_reason(S::kdf_call) == "kdf_over_bound");
    REQUIRE(cert::budget_reason(S::kdf_scan) == "walk_budget");

    cert::Budget b(small(), {}, std::nullopt, {});
    b.note_memory();
    REQUIRE(b.stopped() == S::memory);
    REQUIRE_FALSE(b.step());
}

TEST_CASE("cert budget: a stop or a clock that throws is a stop with the reason deadline_exceeded", "[cert][budget]") {
    cert::Budget by_stop(cert::BudgetLimits{}, {}, std::nullopt, []() -> bool { throw 1; });
    STATIC_REQUIRE(noexcept(by_stop.step()));
    STATIC_REQUIRE(noexcept(by_stop.admit_kdf(1)));
    STATIC_REQUIRE(noexcept(by_stop.halted()));
    REQUIRE_FALSE(by_stop.step());
    REQUIRE(by_stop.stopped() == cert::BudgetStop::stop);
    REQUIRE(cert::budget_reason(by_stop.stopped()) == "deadline_exceeded");
    REQUIRE_FALSE(by_stop.step()); // sticky

    cert::Budget by_kdf(cert::BudgetLimits{}, {}, std::nullopt, []() -> bool { throw std::runtime_error("stop"); });
    REQUIRE_FALSE(by_kdf.admit_kdf(1));
    REQUIRE(by_kdf.stopped() == cert::BudgetStop::stop);
    REQUIRE(by_kdf.derivations() == 0);

    cert::Budget by_halted(cert::BudgetLimits{}, {}, std::nullopt, []() -> bool { throw 1; });
    REQUIRE(by_halted.halted());
    REQUIRE(by_halted.stopped() == cert::BudgetStop::stop);

    const TimePoint deadline{};
    cert::Budget by_clock(cert::BudgetLimits{}, []() -> TimePoint { throw 1; }, deadline, {});
    REQUIRE_FALSE(by_clock.step());
    REQUIRE(by_clock.stopped() == cert::BudgetStop::stop);
}

TEST_CASE("cert budget: a budget is neither copied nor moved, so it cannot be forked", "[cert][budget]") {
    STATIC_REQUIRE_FALSE(std::is_copy_constructible_v<cert::Budget>);
    STATIC_REQUIRE_FALSE(std::is_copy_assignable_v<cert::Budget>);
    STATIC_REQUIRE_FALSE(std::is_move_constructible_v<cert::Budget>);
    STATIC_REQUIRE_FALSE(std::is_move_assignable_v<cert::Budget>);
}
