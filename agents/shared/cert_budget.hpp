/**
 * cert_budget.hpp -- the ONE budget a certificate read spends: how many nested reads, how many objects and how many
 * octets of them it may take, how many key-derivation units it may ask for, and whether the action it belongs to has
 * run out of time. Pure and portable: no I/O, no library; the time comes from an injected clock and the action's
 * stop callback.
 *
 * ONE BUDGET PER CONTAINER. A container handed to a parser (one file with every PEM block, nested structure, safe
 * and derivation in it; one image with all its signature regions; one firmware variable) gets one Budget. A nested
 * decoder takes the caller's `Budget&` and never builds one, so the limits hold across the whole container and not
 * per decoder. The ONLY way production text builds a Budget is `production_budget()`; the lexical gate in
 * tests/test_certificates_no_key_material.py refuses any other construction in agents/shared/cert_*.hpp and in the
 * certificates plugin source. The budget is neither copyable nor movable, so it cannot be forked.
 *
 * WHAT IS CHARGED.
 *  - `step()` is one nested read (one TLV, one packet, one blob, one PEM marker, one candidate); it also asks the
 *    action's stop and the deadline, so a long decode ends between two reads and never inside one.
 *  - `admit_object(n)` is one delivered object and its `n` octets, charged together.
 *  - `admit_kdf(iterations)` is asked before EVERY key derivation: one derivation over the per-call limit, the
 *    container's running total, what is left of the scan's own budget, the encrypted-safe count, then the stop.
 *  - memory has no number: it is a caught allocation failure, recorded with `note_memory()`.
 *
 * A STOP THAT THROWS IS A STOP. The three calls that ask the stop and the clock (`step()`, `admit_kdf()` and `halted()`)
 * are noexcept: a stop or a clock that throws is recorded as `BudgetStop::stop` and answers like any other stop, so a
 * reader's `noexcept` caller never sees it and a reader's catch-all only ever sees an allocation failure.
 *
 * STICKY. The first refusal is final: every later call answers it again, so a reader that goes on after a refusal
 * still reads and derives nothing, and `stopped()` names the one cause.
 *
 * THE REASON TABLE. `budget_reason()` is the only place a stop becomes a coverage reason: the action ran out of time
 * or was told to stop (`deadline_exceeded`); a count, an octet total, a nested-read total, a key-derivation total, a
 * safe count or an allocation ran out (`resource_exhausted`); one derivation asked for more than the per-call limit
 * (`kdf_over_bound`); the key-derivation work of the whole scan, over all its slices, ran out (`walk_budget`, the
 * token of every budget a scan's walk spends). A container whose candidates were left untried because the derivation
 * total ran out is therefore `resource_exhausted`, distinct from the one derivation that was too large and from the
 * scan's remainder.
 *
 * NOT DONE. A step asks the stop on every call (one predicate call per nested read). ponytail: a stride is the
 * upgrade if profiling shows the predicate cost.
 */
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string_view>
#include <utility>

namespace yuzu::shared::cert {

/// THE one cap on certificates (objects) one source gives. No other constant of this value stands for it.
inline constexpr std::size_t kMaxCertsPerSource = 4096;
/// Nested reads one container may take: one per octet of the largest file window (16 MiB).
inline constexpr std::uint64_t kMaxDecodeSteps = 16'777'216;
/// Octets of delivered objects one container may take: the largest file window (16 MiB).
inline constexpr std::uint64_t kMaxDecodedBytes = 16u * 1024 * 1024;
/// One derivation at most this many iterations (every real-tool default is 2,000 to 100,000).
inline constexpr std::uint64_t kKdfMaxIterations = 1'000'000;
/// One container's derivations together at most this many iteration units.
inline constexpr std::uint64_t kKdfMaxTotalIterations = 3'000'000;
/// One container at most this many encrypted safes.
inline constexpr std::size_t kKdfMaxEncryptedSafes = 16;
/// One SCAN's derivations together at most this many iteration units: 64 containers at their own total. A scan is many
/// slices; the cursor carries what it has spent (a u32 of exact iteration units, so the value fits it).
inline constexpr std::uint64_t kScanKdfBudget = 64 * kKdfMaxTotalIterations;
static_assert(kScanKdfBudget <= 0xFFFFFFFFu, "the scan's derivation work is a u32 of the cursor body");

/// Why a budget stopped. `none` while it has not.
enum class BudgetStop : std::uint8_t {
    none,
    deadline,  ///< the injected clock passed the deadline
    stop,      ///< the action's stop callback answered true
    steps,     ///< nested reads over the step limit
    objects,   ///< delivered objects over the object limit
    bytes,     ///< delivered octets over the octet limit
    memory,    ///< an allocation failed (recorded, never counted)
    kdf_call,  ///< one derivation over the per-call limit
    kdf_total, ///< the container's derivations over the total limit
    kdf_safes, ///< encrypted safes over the safe limit
    kdf_scan,  ///< the derivations over what is left of the scan's budget (kScanKdfBudget, over all its slices)
};

/// The coverage reason of a stop; empty for `none`. The one table (see THE REASON TABLE).
[[nodiscard]] constexpr std::string_view budget_reason(BudgetStop s) noexcept {
    switch (s) {
    case BudgetStop::none:
        return {};
    case BudgetStop::deadline:
    case BudgetStop::stop:
        return "deadline_exceeded";
    case BudgetStop::kdf_call:
        return "kdf_over_bound";
    case BudgetStop::kdf_scan:
        return "walk_budget";
    case BudgetStop::steps:
    case BudgetStop::objects:
    case BudgetStop::bytes:
    case BudgetStop::memory:
    case BudgetStop::kdf_total:
    case BudgetStop::kdf_safes:
        return "resource_exhausted";
    }
    return "resource_exhausted";
}

struct BudgetLimits {
    std::uint64_t steps = kMaxDecodeSteps;
    std::size_t objects = kMaxCertsPerSource;
    std::uint64_t bytes = kMaxDecodedBytes;
    std::uint64_t kdf_call = kKdfMaxIterations;
    std::uint64_t kdf_total = kKdfMaxTotalIterations;
    std::size_t kdf_safes = kKdfMaxEncryptedSafes;
    /// The iteration units the scan has left for this container and every one after it (kScanKdfBudget less what the
    /// cursor says was spent); a read that is not part of a scan keeps the whole budget.
    std::uint64_t kdf_scan_left = kScanKdfBudget;
    /// The most octets one object is held whole: a body that decodes to more is hashed in windows and never held (a PEM
    /// framing). It is the row layer's kMaxObjectBytes, pinned equal by a static_assert in certificates_discover.hpp.
    std::uint64_t object = 4u * 1024 * 1024;
};

/// `safe` is a decrypt of one encrypted safe and counts against the safe limit.
enum class KdfUse : std::uint8_t { check, safe };

class Budget {
public:
    using Clock = std::function<std::chrono::steady_clock::time_point()>;
    using StopFn = std::function<bool()>;

    Budget(const BudgetLimits& limits, Clock now, std::optional<std::chrono::steady_clock::time_point> deadline,
           StopFn stop)
        : limits_(limits), now_(std::move(now)), deadline_(deadline), stop_(std::move(stop)) {}
    Budget(const Budget&) = delete;
    Budget& operator=(const Budget&) = delete;

    /// One nested read. False once the budget has stopped, for any cause.
    [[nodiscard]] bool step() noexcept {
        if (stopped_ != BudgetStop::none)
            return false;
        if (steps_ >= limits_.steps)
            return refuse(BudgetStop::steps);
        if (!time_left())
            return false;
        ++steps_;
        return true;
    }

    /// One delivered object of `octets` octets, charged together.
    [[nodiscard]] bool admit_object(std::uint64_t octets) noexcept {
        if (stopped_ != BudgetStop::none)
            return false;
        if (objects_ >= limits_.objects)
            return refuse(BudgetStop::objects);
        if (octets > limits_.bytes - bytes_)
            return refuse(BudgetStop::bytes);
        ++objects_;
        bytes_ += octets;
        return true;
    }

    /// One key derivation of `iterations` iteration units, asked BEFORE the derivation runs.
    [[nodiscard]] bool admit_kdf(std::uint64_t iterations, KdfUse use = KdfUse::check) noexcept {
        if (stopped_ != BudgetStop::none)
            return false;
        if (iterations > limits_.kdf_call)
            return refuse(BudgetStop::kdf_call);
        if (iterations > limits_.kdf_total - kdf_total_)
            return refuse(BudgetStop::kdf_total);
        if (iterations > limits_.kdf_scan_left - kdf_total_) // kdf_total_ never passes kdf_scan_left: both are checked first
            return refuse(BudgetStop::kdf_scan);
        if (use == KdfUse::safe && safes_ >= limits_.kdf_safes)
            return refuse(BudgetStop::kdf_safes);
        if (!time_left())
            return false;
        kdf_total_ += iterations;
        ++derivations_;
        if (use == KdfUse::safe)
            ++safes_;
        return true;
    }

    /// An allocation failed while the container was read.
    void note_memory() noexcept {
        if (stopped_ == BudgetStop::none)
            stopped_ = BudgetStop::memory;
    }

    /// True once the budget has stopped for any cause. Asks the stop and the deadline without charging a step, so a read
    /// that is not a nested decode (a SQLite progress handler) can end between two statements.
    [[nodiscard]] bool halted() noexcept { return stopped_ != BudgetStop::none || !time_left(); }

    [[nodiscard]] BudgetStop stopped() const noexcept { return stopped_; }
    [[nodiscard]] bool ok() const noexcept { return stopped_ == BudgetStop::none; }
    /// Derivations admitted: the work actually done, since a reader derives only after an `admit_kdf` true.
    [[nodiscard]] std::size_t derivations() const noexcept { return derivations_; }
    /// The iteration units admitted: what this container adds to the scan's count of work spent.
    [[nodiscard]] std::uint64_t kdf_spent() const noexcept { return kdf_total_; }
    [[nodiscard]] std::uint64_t steps() const noexcept { return steps_; }
    [[nodiscard]] std::size_t objects() const noexcept { return objects_; }
    [[nodiscard]] std::uint64_t bytes() const noexcept { return bytes_; }
    [[nodiscard]] const BudgetLimits& limits() const noexcept { return limits_; }

private:
    bool refuse(BudgetStop why) noexcept {
        stopped_ = why;
        return false;
    }

    /// The stop callback, then the deadline on the injected clock. False (and recorded) when either fires. A stop or a
    /// clock that throws is a stop.
    bool time_left() noexcept {
        try {
            if (stop_ && stop_())
                return refuse(BudgetStop::stop);
            if (deadline_ && now_ && now_() >= *deadline_)
                return refuse(BudgetStop::deadline);
        } catch (...) {
            return refuse(BudgetStop::stop);
        }
        return true;
    }

    BudgetLimits limits_;
    Clock now_;
    std::optional<std::chrono::steady_clock::time_point> deadline_;
    StopFn stop_;
    std::uint64_t steps_ = 0;
    std::size_t objects_ = 0;
    std::uint64_t bytes_ = 0;
    std::uint64_t kdf_total_ = 0;
    std::size_t safes_ = 0;
    std::size_t derivations_ = 0;
    BudgetStop stopped_ = BudgetStop::none;
};

/// The one factory production text builds a Budget with: the production limits (less the scan's work already spent, when
/// `scan_left` says so) and the action's stop, and no clock or deadline of its own, so a decoder's `deadline_exceeded` always means the action ran out of time.
[[nodiscard]] inline Budget production_budget(Budget::StopFn stop, std::uint64_t scan_left = kScanKdfBudget) {
    BudgetLimits limits;
    limits.kdf_scan_left = scan_left;
    return Budget(limits, {}, std::nullopt, std::move(stop));
}

} // namespace yuzu::shared::cert
